//! From `create`/`run` options to a sandbox request: the agent or workload, workspaces, `--clone`,
//! and the kit plan (load, pin args, order, resolve), with the `KITS` progress section.

use crate::kits::registry::Pull;
use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;

use super::progress::Progress;
use super::{Ctx, DiskSizes, SandboxOpts};
use crate::agents;
use crate::kits::capability;
use crate::kits::load;
use crate::kits::model::{Content, Kind, Kit, Source};
use crate::kits::resolve::{Plan, resolve_for};
use crate::sandbox::{self, CreateRequest, Recorded, Sandbox, name, options};
use crate::smolvm::Runner;
use crate::util;
use crate::workspace::{self, Workspace, clone};

/// Turns sbx's create options into a [`CreateRequest`], all but the image: `agent` is the agent
/// or workload kit name (the `sbx.agent` label and the default name's prefix). `default_to_cwd`:
/// `run` mounts the current directory when no path is given; `create` makes a mountless sandbox.
fn base_request<R: Runner>(
    ctx: &Ctx<R>,
    agent: &str,
    paths: &[String],
    opts: &SandboxOpts,
    default_to_cwd: bool,
) -> Result<CreateRequest> {
    // Before anything else, like sbx; whether a kit declares each path is checked once kits resolve.
    let host_mounts = workspace::parse_mounts(&opts.mount, &ctx.cwd)?;
    let mut workspaces = paths
        .iter()
        .map(|p| Workspace::parse(p, &ctx.cwd))
        .collect::<Result<Vec<_>>>()?;
    if workspaces.is_empty() && default_to_cwd {
        workspaces.push(Workspace::parse(".", &ctx.cwd)?);
    }
    check_targets(&workspaces)?;
    let name = match &opts.name {
        Some(n) => n.clone(),
        None => name::default_name(
            agent,
            workspaces
                .first()
                .map_or(ctx.cwd.as_path(), |w| w.path.as_path()),
        ),
    };
    name::validate(&name)?;

    let cpus = match opts.cpus {
        Some(c) if c > 0 => options::cap_cpus(c),
        _ => options::host_cpus(),
    };
    let memory_mib = match &opts.memory {
        Some(m) => options::parse_memory(m)?,
        None => options::default_memory_mib(options::host_memory_mib()?),
    };
    let (storage_gib, overlay_gib) = disk_sizes(ctx, &opts.disk)?;
    let env = options::parse_env(&opts.env, &opts.env_file, &ctx.env)?;
    let ports = opts
        .publish
        .iter()
        .map(|p| options::parse_publish(p, &options::free_port))
        .collect::<Result<Vec<_>>>()?;
    // Picked again at each start, as sbx.
    let auto_ports = (opts.publish.iter().zip(&ports))
        .filter(|(spec, _)| options::picks_host(spec))
        .map(|(_, p)| p.arg())
        .collect();
    // A set: -e may override a name from an --env-file.
    let env_names: BTreeSet<_> = env.iter().map(|(name, _)| name.clone()).collect();
    let env_names = env_names.into_iter().collect();
    // Before any smolvm call, so a bad value fails early.
    let skills_mode = crate::skills::resolve_mode(opts.skills.as_deref(), &ctx.settings)?;

    Ok(CreateRequest {
        setup: Some(crate::host_service::namespace(&ctx.paths)),
        rec: Recorded {
            no_fuse: opts.no_fuse,
            read_only_files: opts.read_only_files.clone(),
            auto_ports,
            env_names,
            // Internal test override: this directory is the sandbox's host clipboard.
            clipboard_dir: ctx.env.get("SMOLBENTO_CLIPBOARD_DIR").cloned(),
            ..Default::default()
        },
        name,
        agent: agent.into(),
        workspaces,
        cpus,
        memory_mib,
        gpu: opts.gpu,
        storage_gib,
        overlay_gib,
        env,
        ports,
        created: ctx.now,
        cpus_set: opts.cpus.is_some(),
        memory_set: opts.memory.is_some(),
        host_mounts,
        skills_mode,
        skills_asked: opts.skills.is_some(),
        mcp: opts.static_mcp.clone(),
        ..Default::default()
    })
}

/// Whether smolvm's `--gpu` works here: on Linux it needs a render node. Unit tests have one, so
/// they read the same on every host.
fn host_has_gpu() -> bool {
    let render_node = |d: std::fs::ReadDir| {
        (d.flatten()).any(|e| e.file_name().to_string_lossy().starts_with("renderD"))
    };
    cfg!(any(test, not(target_os = "linux")))
        || std::fs::read_dir("/dev/dri").is_ok_and(render_node)
}

/// The full capability types `--reject-capability` names: a bare `volume@1` is Docker's.
pub(crate) fn rejected_types(given: &[String]) -> Result<Vec<String>> {
    (given.iter())
        .map(|t| {
            let full = match t.contains('/') {
                true => t.clone(),
                false => format!("{}{t}", crate::kits::CAP_NS),
            };
            if !crate::kits::v3::is_type(&full) {
                bail!("--reject-capability {t:?} isn't a capability type, such as volume@1");
            }
            Ok(full)
        })
        .collect()
}

/// Kit args need a kit: a `--kit` or a workload kit as the target. Like sbx this fails on every
/// command, including `run` of an existing sandbox.
pub(crate) fn check_kit_args(targets: &[String], opts: &SandboxOpts) -> Result<()> {
    // Every target is a workload kit, built-in agents included.
    if targets.is_empty() && opts.kit.is_empty() && opts.kit_args.given() {
        bail!("kit arguments were supplied but no kits were referenced");
    }
    Ok(())
}

/// The workload `kit_target` found, not loaded yet: a saved template's kits, a built-in agent's
/// kit or a workload kit.
pub(crate) enum Workload {
    /// A saved template: its recorded kits, loaded by their pinned refs.
    Template(Box<crate::templates::Entry>),
    /// A built-in agent's published kit, by `agents::kit_ref`.
    Agent {
        name: String,
        reference: String,
    },
    Ref(String),
}

/// smolvm's disk sizes in GiB, `(storage, overlay)`; `None` keeps smolvm's default. The root
/// filesystem's changes are the overlay. Docker's data and a clone's workspace share the storage
/// disk, so the larger of their sizes wins; without an environment file's `dockerSize`, the
/// `sandbox.disk.dockerVolume` setting applies.
fn disk_sizes<R: Runner>(ctx: &Ctx<R>, d: &DiskSizes) -> Result<(Option<u32>, Option<u32>)> {
    let gib = |v: Option<&str>, what| v.map(|v| util::size_gib(v, what)).transpose();
    let setting = ctx.settings.value("sandbox.disk.dockerVolume")?;
    let docker = match &d.docker {
        Some(v) => gib(Some(v), "sandboxOptions.dockerSize")?,
        None => gib(
            Some(setting.as_str()).filter(|v| !v.is_empty()),
            "sandbox.disk.dockerVolume",
        )?,
    };
    let cloned = gib(
        d.cloned_workspace.as_deref(),
        "sandboxOptions.clonedWorkspaceSize",
    )?;
    let overlay = gib(d.root.as_deref(), "sandboxOptions.rootSize")?;
    Ok((docker.max(cloned), overlay))
}

/// What `run` and `create` do about a default name (no `--name`), as sbx 0.53 does for two folders
/// with the same name. With `reuse` (`run`), the sandbox for this folder and agent is returned
/// whatever it's called. Otherwise a default name that another folder's sandbox holds is refused
/// with a suggested name, or, with `sandbox.autoName`, replaced by it.
pub(crate) fn settle_default_name<R: Runner>(
    ctx: &Ctx<R>,
    req: &mut CreateRequest,
    opts: &SandboxOpts,
    reuse: bool,
) -> Result<Option<Sandbox>> {
    if opts.name.is_some() {
        return Ok(None);
    }
    let Some(ws) = req.workspaces.first().map(|w| w.path.clone()) else {
        return Ok(None);
    };
    let here = ws.display().to_string();
    let all = sandbox::list(&ctx.vm)?;
    let mine = |s: &&Sandbox| s.meta.agent == req.agent && s.meta.workspace() == Some(&here);
    if reuse && let Some(sb) = all.iter().find(mine) {
        return Ok(Some(sb.clone()));
    }
    let Some(owner) = all.iter().find(|s| s.name() == req.name && !mine(s)) else {
        return Ok(None);
    };
    let used_by = owner.meta.workspace().unwrap_or("(none)");
    let suggested = name::suggest_name(&req.agent, &ws, |n| {
        all.iter().any(|s| name::same(s.name(), n))
    });
    if ctx.settings.bool("sandbox.autoName")? {
        eprintln!(
            "note: {} is used by workspace {used_by}; naming this sandbox {suggested}",
            req.name
        );
        req.name = suggested;
        return Ok(None);
    }
    bail!(
        "sandbox name \"{}\" is already used by workspace \"{used_by}\"; pass --name to choose a \
         different name, such as --name {suggested}",
        req.name
    )
}

/// sbx's rules for `PATH:TARGET`: the primary stays at its host path, and no two workspaces share
/// a guest path.
fn check_targets(workspaces: &[Workspace]) -> Result<()> {
    if let Some(t) = workspaces.first().and_then(|w| w.target.as_deref()) {
        bail!("primary workspace is mounted at its host path (remove the target \"{t}\")");
    }
    let mut seen = std::collections::HashSet::new();
    for w in workspaces {
        let guest = w.guest();
        if !seen.insert(guest.clone()) {
            bail!("workspace target {guest} given twice");
        }
    }
    Ok(())
}

/// The request for `targets` (a built-in agent or a workload kit REF, then workspace paths), and
/// its workload: a saved template given with `-t`, the agent's kit or the workload kit. Loads no
/// kit (a workload kit's name comes from `load::kit_name`); `kit_plan` loads them.
pub(crate) fn kit_target<R: Runner>(
    ctx: &Ctx<R>,
    targets: &[String],
    opts: &SandboxOpts,
    default_to_cwd: bool,
) -> Result<(CreateRequest, Workload)> {
    let (target, paths) = targets.split_first().context("specify an agent")?;
    if let Some(r) = agents::retired(target) {
        bail!(r.refusal());
    }
    let store = crate::templates::Store::new(&ctx.paths);
    let saved = match &opts.template {
        Some(t) => store.find_ref(t)?,
        None => None,
    };
    if let Some(e) = saved {
        e.check_current()?;
        let same = *target == e.agent
            || (looks_like_kit(target) && load::kit_name(ctx, target)? == e.agent);
        if !same {
            bail!(
                "template {} was saved from a {a} sandbox; run it with {a}",
                e.full(),
                a = e.agent
            );
        }
        let mut req = base_request(ctx, &e.agent, paths, opts, default_to_cwd)?;
        req.template_pack = Some(store.pack(&e));
        req.rec.template = Some(e.full());
        req.image = e.image.clone();
        return Ok((req, Workload::Template(Box::new(e))));
    }
    if let Some(reference) = agents::kit_ref(&ctx.env, target) {
        let req = base_request(ctx, target, paths, opts, default_to_cwd)?;
        let name = target.clone();
        return Ok((req, Workload::Agent { name, reference }));
    }
    if !looks_like_kit(target) {
        bail!(agents::unknown(target));
    }
    let name = load::kit_name(ctx, target)?;
    let req = base_request(ctx, &name, paths, opts, default_to_cwd)?;
    Ok((req, Workload::Ref(target.clone())))
}

/// Whether any kit flag was given (`run` warns that they don't apply to an existing sandbox).
pub(crate) fn has_kit_flags(opts: &SandboxOpts) -> bool {
    !opts.kit.is_empty() || opts.kit_args.given()
}

/// The second half of `kit_target`, for a sandbox about to be created: loads the workload kit
/// (filling `req`'s image) and the `--kit` mixins, each a step under `KITS`, and resolves them
/// with the kit args and `req`'s working directory. Touches neither smolvm's machines nor the
/// policy: `provision::create` applies the plan.
#[tracing::instrument(name = "kit_resolve", skip_all, fields(sandbox = %req.name))]
pub(crate) fn kit_plan<R: Runner>(
    ctx: &Ctx<R>,
    req: &mut CreateRequest,
    workload: Workload,
    opts: &SandboxOpts,
    p: &Progress,
) -> Result<Plan> {
    let mut kits = KitsSection::new(p, &req.name, Pull::from_flag(opts.pull.as_deref())?);
    let docker_enabled = ctx.settings.bool("docker.enabled")?;
    // A template's own mixins, and every recorded kit's args.
    let mut recorded: Vec<Kit> = Vec::new();
    let mut recorded_args: Vec<(String, Vec<String>)> = Vec::new();
    let (workload_source, mut workload) = match workload {
        Workload::Template(e) => {
            let offline = opts.pull.as_deref() == Some("never");
            // docker.enabled=false leaves out the docker kit the source sandbox had.
            let records = e
                .kits
                .iter()
                .filter(|r| docker_enabled || r.reference != "builtin:docker");
            for (i, rec) in records.enumerate() {
                // The workload record is the agent's own kit for an agent's template.
                let agent = (i == 0 && e.is_agent_template(&ctx.env)).then_some(e.agent.as_str());
                let mut kit = kits.load_pinned(ctx, &rec.reference, offline, agent)?;
                kit.content = match (i, kit.content) {
                    // The template's pack boots; its source image is recorded.
                    (0, _) => Content::Image(e.image.clone()),
                    // A mixin's layers are in the pack already.
                    (_, Content::Oci(_)) => Content::None,
                    (_, content) => content,
                };
                let args = rec.args.iter().map(|(k, v)| format!("{k}={v}")).collect();
                recorded_args.push((kit.name.clone(), args));
                recorded.push(kit);
            }
            let mut workload = recorded.remove(0);
            // What the source sandbox ran: its kit may take its command from an image the pack
            // replaced, or (a Smolfile) have none.
            workload.command = Some(e.command.clone());
            (None, workload)
        }
        Workload::Agent { name, reference } => {
            let kit = kits.load_agent(ctx, &name, &reference)?;
            (Some(name), kit)
        }
        Workload::Ref(target) => {
            let kit = kits.load(ctx, &target, load::Position::Agent)?;
            if kit.kind == Kind::Mixin {
                // sbx's report, then how to use the mixin.
                bail!(
                    "{}\n{target} is a mixin; add it with --kit to an agent, e.g. bento run shell \
                     --kit {target}",
                    capability::incoherent(&[capability::NO_WORKLOAD.to_string()])
                );
            }
            (Some(target), kit)
        }
    };
    // A template already set the image; its docker kit comes only from its recorded kits.
    let mut docker_kit = false;
    if req.template_pack.is_none() {
        load::check_launchable(ctx, &mut workload, Some(&req.name))?;
        // A Smolfile kit gets a login shell, recorded in `sbx.command` so every attach launches
        // the same thing.
        if workload.command.is_none() {
            workload.command = Some(vec!["bash".into(), "-l".into()]);
        }
        // `-t IMAGE` replaces the kit's image and keeps its capabilities.
        if let Some(image) = &opts.template {
            workload.content = Content::Image(image.clone());
        }
        if let Content::Image(image) = &workload.content {
            // Kits come from the kit cache under `--pull never`, and a local archive or rootfs
            // isn't pulled; only a registry image would be, by smolvm, when it's missing.
            if opts.pull.as_deref() == Some("never")
                && image != "-"
                && !std::path::Path::new(image).exists()
            {
                bail!(super::Unsupported(format!(
                    "--pull never can't boot {image}: smolvm pulls a missing registry image; use \
                     a saved template, a kit, or a local archive"
                )));
            }
            req.image = image.clone();
        }
        docker_kit = wants_docker(&workload, docker_enabled);
    }
    let mut args = opts.kit_args.values()?;
    for (kit, pins) in &recorded_args {
        args.pin(kit, pins)?;
    }
    let mixins = recorded
        .into_iter()
        .map(Ok)
        .chain(
            opts.kit
                .iter()
                .map(|r| kits.load(ctx, r, load::Position::Kit)),
        )
        .collect::<Result<Vec<_>>>()?;
    for (source, pins) in &opts.kit_pins {
        let given = mixins.len() - opts.kit.len();
        let kit = match opts.kit.iter().position(|k| k == source) {
            Some(i) => &mixins[given + i],
            None if workload_source.as_ref() == Some(source) => &workload,
            None => continue,
        };
        args.pin(&kit.name, pins)?;
    }
    let mut mixins = with_docker_kit(docker_kit, mixins)?;
    crate::kits::resolve::check_formats(&workload, &mixins)?;
    crate::kits::resolve::warn_v2(std::iter::once(&workload).chain(&mixins));
    let mut skipped = Vec::new();
    if req.rec.no_fuse {
        for k in std::iter::once(&mut workload).chain(&mut mixins) {
            skipped.extend(crate::kits::resolve::without_fuse(k)?);
        }
    }
    if !host_has_gpu() {
        for k in std::iter::once(&mut workload).chain(&mut mixins) {
            skipped.extend(crate::kits::resolve::without_gpu(k)?);
        }
    }
    let linux = cfg!(target_os = "linux");
    if req.rec.clipboard_dir.is_none() && !crate::bridge::clipboard_available(&ctx.env, linux) {
        for k in std::iter::once(&mut workload).chain(&mut mixins) {
            skipped.extend(crate::kits::resolve::without_clipboard(k)?);
        }
    }
    if !docker_enabled {
        for k in std::iter::once(&mut workload).chain(&mut mixins) {
            skipped.extend(crate::kits::resolve::without_dockerd(k)?);
        }
    }
    let hosted = crate::provision::may_host(ctx, &req.name)?;
    // `WORKSPACE` is where a mountless sandbox works: the image's WORKDIR (`apply` sets it too).
    req.rec.image_workdir = crate::kits::apply::image_workdir(&workload).map(String::from);
    // The runtime-owned values last, so `${{ kit.env.* }}` sees the sandbox's (sbx@1).
    let mut create_env = req.env.clone();
    create_env.extend(crate::sandbox::env::runtime(req));
    let reject = rejected_types(&opts.reject_capability)?;
    let asked = |t: &String| {
        (std::iter::once(&workload).chain(&mixins)).any(|k| k.caps.iter().any(|c| c.ty == *t))
    };
    for t in reject.iter().filter(|t| !asked(t)) {
        crate::warning!("--reject-capability {t}: none of the kits asks for it");
    }
    let workdir = req.workdir();
    let mut plan = resolve_for(
        workload,
        mixins,
        &args,
        &workdir,
        &create_env,
        hosted,
        &reject,
    )?;
    plan.skipped.extend(skipped);
    if let Some(t) = &req.rec.template {
        let layered = crate::kits::compose::layered_names(&plan)?;
        if !layered.is_empty() {
            bail!(
                "-t {t} can't be combined with kits that add image layers ({}): a template's \
                 filesystem is saved whole",
                layered.join(", ")
            );
        }
    }
    plan.warn_skipped();
    Ok(plan)
}

/// The `KITS` section, shown only once a kit is pulled or built: kits with nothing to fetch
/// (shipped, v2 or Smolfile) wait for it and are listed `✓ REF — cached` when it opens.
struct KitsSection<'a> {
    p: &'a Progress,
    /// The sandbox being created: its registry logins may be used for the pulls.
    sandbox: String,
    /// `--pull`: when a cached kit tag is asked again.
    pull: Pull,
    open: bool,
    /// Kits loaded without a fetch before the section opened.
    waiting: Vec<String>,
}

impl<'a> KitsSection<'a> {
    fn new(p: &'a Progress, sandbox: &str, pull: Pull) -> Self {
        Self {
            p,
            sandbox: sandbox.to_string(),
            pull,
            open: false,
            waiting: Vec::new(),
        }
    }

    /// Loads kit `reference`: a pull or build is a step, `○ REF — pulling…` or `building…`,
    /// then `✓ REF — ready`, or `cached` when the kit cache already had it all.
    fn load<R: Runner>(
        &mut self,
        ctx: &Ctx<R>,
        reference: &str,
        position: load::Position,
    ) -> Result<Kit> {
        let (sandbox, pull) = (self.sandbox.clone(), self.pull);
        self.fetch(reference, |before| {
            load::fetch(ctx, reference, pull, Some(&sandbox), position, before)
        })
    }

    /// `load` for a template's kit `reference` (pinned): `load::pinned`.
    fn load_pinned<R: Runner>(
        &mut self,
        ctx: &Ctx<R>,
        reference: &str,
        offline: bool,
        agent: Option<&str>,
    ) -> Result<Kit> {
        let sandbox = self.sandbox.clone();
        self.fetch(load::unpinned(reference), |before| {
            load::pinned(ctx, reference, offline, agent, Some(&sandbox), before)
        })
    }

    /// `load` for built-in agent `name`'s kit, shown by its `reference`.
    fn load_agent<R: Runner>(&mut self, ctx: &Ctx<R>, name: &str, reference: &str) -> Result<Kit> {
        let (sandbox, pull) = (self.sandbox.clone(), self.pull);
        self.fetch(reference, |before| {
            load::agent(ctx, name, None, pull, Some(&sandbox), before)
        })
    }

    /// Runs `load` (given the hook it calls before a fetch) with `reference`'s step.
    #[tracing::instrument(name = "kit_load", skip_all, fields(kit = %reference, fetch = tracing::field::Empty))]
    fn fetch(
        &mut self,
        reference: &str,
        load: impl FnOnce(&mut dyn FnMut(load::Fetch)) -> Result<(Kit, bool)>,
    ) -> Result<Kit> {
        let span = tracing::Span::current();
        let mut step = None;
        let loaded = load(&mut |fetch| {
            self.open_section();
            let doing = match fetch {
                load::Fetch::Pull => "pulling",
                load::Fetch::Build => "building",
            };
            span.record("fetch", doing);
            step = Some(self.p.step(reference, doing));
        });
        match (loaded, step) {
            (Ok((kit, cached)), Some(s)) => {
                s.done(if cached { "cached" } else { "ready" });
                Ok(kit)
            }
            (Ok((kit, _)), None) => {
                if self.open {
                    self.p.done(reference, "cached");
                } else {
                    self.waiting.push(reference.to_string());
                }
                Ok(kit)
            }
            (Err(e), Some(s)) => {
                s.fail();
                Err(e)
            }
            (Err(e), None) => Err(e),
        }
    }

    fn open_section(&mut self) {
        if !self.open {
            self.open = true;
            self.p.section("KITS");
            for reference in self.waiting.drain(..) {
                self.p.done(&reference, "cached");
            }
        }
    }
}

/// The mixins, plus the shipped docker kit (one `dockerd@1` request) for a Docker-enabled image
/// unless `--kit docker` already added it. Other kits' `provides` don't decide: a kit that starts
/// its own dockerd declares `dockerd@1` (`autoStart: false`), and the merge collapses duplicate
/// requests.
fn with_docker_kit(docker_image: bool, mut mixins: Vec<Kit>) -> Result<Vec<Kit>> {
    if docker_image && !mixins.iter().any(|k| k.source == Source::Builtin("docker")) {
        mixins.push(load::builtin("docker").expect("the docker kit is shipped")?);
    }
    Ok(mixins)
}

/// Whether a workload kit gets the `docker` kit: a prebuilt kit when its manifest asks for an
/// engine, a plain image when its name says it's Docker-enabled; never with `docker.enabled=false`.
fn wants_docker(kit: &Kit, enabled: bool) -> bool {
    enabled
        && match &kit.content {
            Content::Oci(_) => kit.starts_docker,
            Content::Image(image) => is_docker_image(image),
            _ => false,
        }
}

/// True for Docker's `-docker` template variants, which bundle a Docker engine: how an image given
/// with `-t` (not a kit) is judged.
fn is_docker_image(image: &str) -> bool {
    image.rsplit_once(':').is_some_and(|(_, tag)| {
        !tag.contains('/') && (tag.ends_with("-docker") || tag.contains("-docker-"))
    })
}

/// A path or a registry reference rather than a misspelt agent, which mustn't reach a registry.
/// As in sbx a bare word is only an agent name, tag or not (`alpine:3`), dotted or not (`.hidden`);
/// a reference is `.`, `..` or needs a `/` (`./kit`, `../kit`, `org/kit`).
fn looks_like_kit(target: &str) -> bool {
    target.contains('/') || target == "." || target == ".."
}

/// Resolves `--clone` into `req.clone`. Only for a sandbox that is about to be created: `--clone`
/// is a no-op when `run` re-attaches to an existing one.
pub(crate) fn resolve_clone(req: &mut CreateRequest, opts: &SandboxOpts) -> Result<()> {
    if opts.clone {
        let primary = req
            .workspaces
            .first()
            .context("--clone needs a workspace path, e.g. `bento create --clone claude .`")?;
        let primary_path = primary.path.clone();
        let source = clone::source(&primary_path)?;
        clone::check_own_objects(&source)?;
        // Every writable extra that is a repo's top folder is cloned too; anything else stays a
        // mount, as given.
        let mut seen = vec![(primary_path, source.git_dir.clone())];
        let mut extra = Vec::new();
        for w in req.workspaces.iter().skip(1).filter(|w| !w.read_only) {
            let Some(c) = clone::repo_top(&w.path)? else {
                continue;
            };
            if let Some((other, _)) = seen.iter().find(|(_, g)| *g == c.git_dir) {
                bail!(
                    "--clone: {} and {} are the same repository",
                    other.display(),
                    w.path.display()
                );
            }
            clone::check_own_objects(&c)?;
            seen.push((w.path.clone(), c.git_dir.clone()));
            extra.push((c, w.guest()));
        }
        req.clone = Some(source);
        req.extra_clones = extra;
    }
    Ok(())
}

#[cfg(test)]
#[path = "request_tests.rs"]
mod tests;

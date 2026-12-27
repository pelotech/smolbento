//! create, start, stop, rm, prune and reset.

use std::collections::HashSet;
use std::io::Write;
use std::path::Path;
use std::time::UNIX_EPOCH;

use anyhow::{Context, Result, bail};

use super::progress::{CreateSteps, Progress};
use super::request::{
    Workload, check_kit_args, kit_plan, kit_target, resolve_clone, settle_default_name,
};
use super::{
    CreateArgs, Ctx, Done, OutputArgs, PruneArgs, ResetArgs, RmArgs, SandboxOpts, confirm,
};
use crate::provision;
use crate::sandbox::{self, CreateRequest, Event, Sandbox, name, session};
use crate::smolvm::Runner;
use crate::workspace::{self, Workspace, clone};

#[tracing::instrument(name = "bento_create", skip_all)]
pub fn create<R: Runner>(ctx: &mut Ctx<R>, a: &CreateArgs) -> Result<i32> {
    check_kit_args(&a.targets, &a.opts)?;
    let (mut req, workload) = kit_target(ctx, &a.targets, &a.opts, false)?;
    settle_default_name(ctx, &mut req, &a.opts, false)?;
    let p = Progress::for_ctx(ctx, a.no_progress);
    let sb = create_reported(ctx, &p, &mut req, workload, &a.opts, None)?;
    p.finish(&format!("Created sandbox {}", sb.name()));
    p.hint(&format!("bento run --name {}", sb.name()));
    Ok(0)
}

/// Creates the sandbox `kit_target` described, reporting it to `p`: the `SANDBOX` section, then
/// the `KITS`, `IMAGE` and `SETUP` steps. The caller prints the finish line. A taken name fails
/// before anything is printed or any kit is fetched. `replacing` (`recreate`) is the sandbox that
/// has the name: it's deleted once the kits are loaded.
pub(crate) fn create_reported<R: Runner>(
    ctx: &Ctx<R>,
    p: &Progress,
    req: &mut CreateRequest,
    workload: Workload,
    opts: &SandboxOpts,
    replacing: Option<&Sandbox>,
) -> Result<Sandbox> {
    let extra = req.host_mounts.iter().map(|m| &m.0);
    check_sensitive(ctx, req.workspaces.iter().map(|w| &w.path).chain(extra))?;
    resolve_clone(req, opts)?;
    if replacing.is_none() {
        provision::check_free(ctx, &req.name)?;
        // One left by a sandbox that was deleted behind bento's back.
        // tck: dockerd@1/removed-store-not-reused
        crate::kits::volume::remove_all(&ctx.paths.docker_stores(), &req.name)?;
    }
    // A running sandbox holds its own ports.
    if !replacing.is_some_and(Sandbox::is_running) {
        provision::check_ports_free(ctx, req.ports.iter().copied())?;
    }
    req.rec.create = super::recreate::created(ctx, &req.name);
    // A bad `--static-mcp` fails here, not after the kits were fetched and built.
    // A built-in agent, not a kit named like one, gets its MCP config written.
    let agent = match &workload {
        Workload::Agent { .. } => true,
        Workload::Template(e) => e.is_agent_template(&ctx.env),
        Workload::Ref(_) => false,
    };
    provision::mcp_attachment(ctx, req, agent)?;
    report_sandbox(p, req, &workload, opts.clone);
    let kits = Some(kit_plan(ctx, req, workload, opts, p)?);
    if let Some(sb) = replacing {
        // Refused now rather than after the delete.
        let volumes = kits.as_ref().map_or(&[][..], |p| &p.merged.volumes);
        let (mounts, _) = crate::kits::volume::plan(&ctx.paths.volumes(), &req.name, volumes)?;
        // A tmpfs has no kept record to compare with, only the sandbox's own.
        // tck: volume@1/recreate-config-compatible
        let tmpfs = sb.meta.volumes.iter().filter(|v| v.disk.is_none());
        for old in tmpfs {
            if let Some(new) = (mounts.iter()).find(|m| m.path == old.path && *m != old) {
                let setting = match new {
                    m if m.disk.is_some() => "tmpfs setting",
                    m if m.size != old.size => "size",
                    _ => "mode",
                };
                bail!(
                    "{}'s tmpfs volume {} has another {setting} in its kits now\n  try: the \
                     earlier kit, or bento rm {0} and create it again",
                    sb.name(),
                    old.path
                );
            }
        }
        delete_machine(ctx, sb, true)?;
    }
    let mut steps = CreateSteps::new(p);
    let created = provision::create_with(
        ctx,
        req,
        &opts.deny_network,
        kits.as_ref(),
        None,
        &mut |e| steps.on(e),
    );
    steps.end(created.is_ok());
    created
}

/// Refuses to mount any of `paths` that overlaps smolbento's own files, as sbx does its own,
/// read-only ones too.
pub(super) fn check_sensitive<'a, R: Runner>(
    ctx: &Ctx<R>,
    paths: impl IntoIterator<Item = &'a std::path::PathBuf>,
) -> Result<()> {
    if ctx.settings.bool("mounts.allowSensitiveState")? {
        return Ok(());
    }
    let p = &ctx.paths;
    let own = [&p.config, &p.data, &p.cache, &ctx.smolvm.home].map(|d| d.as_path());
    for path in paths {
        if let Some(hit) = workspace::overlap(path, &own) {
            bail!(
                "mounting {} would give the sandbox smolbento's own files ({}), such as secrets \
                 and policy\n  try: a narrower folder, or bento settings set \
                 mounts.allowSensitiveState true",
                path.display(),
                hit.display()
            );
        }
    }
    Ok(())
}

/// The `SANDBOX` section, before any kit loads: a workload kit's image is known only once it
/// has, and CPU and memory are what smolbento passes unless a kit's resources change them.
fn report_sandbox(p: &Progress, req: &CreateRequest, workload: &Workload, clone: bool) {
    p.section("SANDBOX");
    p.field("Name", &req.name);
    p.field("Agent", &req.agent);
    let workspaces: Vec<String> = req
        .workspaces
        .iter()
        .enumerate()
        .map(|(i, w)| {
            let mode = match (i, clone, w.read_only) {
                (0, true, _) => "clone",
                (_, _, true) => "ro",
                _ => "rw",
            };
            match &w.target {
                Some(t) => format!("{}:{t} ({mode})", w.path.display()),
                None => format!("{} ({mode})", w.path.display()),
            }
        })
        .collect();
    let workspaces = if workspaces.is_empty() {
        "-".to_string()
    } else {
        workspaces.join(", ")
    };
    p.field("Workspace", &workspaces);
    let image = match workload {
        Workload::Ref(r) | Workload::Agent { reference: r, .. } => format!("from {r}"),
        Workload::Template(_) => req.image.clone(),
    };
    p.field("Image", &image);
    p.field("CPU", &req.cpus.to_string());
    p.field("Memory", &memory(req.memory_mib));
}

/// `32 GiB`, or `768 MiB` when it isn't whole GiB.
fn memory(mib: u64) -> String {
    if mib.is_multiple_of(1024) {
        format!("{} GiB", mib / 1024)
    } else {
        format!("{mib} MiB")
    }
}

/// `start NAME` reports one step per sandbox: `○ NAME — starting…`, then `✓ Started NAME`.
#[tracing::instrument(name = "bento_start", skip_all)]
pub fn start<R: Runner>(ctx: &mut Ctx<R>, names: &[String]) -> Result<i32> {
    let p = Progress::for_ctx(ctx, false);
    provision::sweep_orphans(ctx);
    for n in names {
        let mut sb = sandbox::get(&ctx.vm, n)?;
        sb.check_finished()?;
        let _lock = if sb.is_running() {
            None
        } else {
            Some(provision::lock_start(ctx, &mut sb)?)
        };
        provision::refresh_services(ctx, &sb);
        if sb.is_running() {
            writeln!(&ctx.out, "{n} is already running")?;
            continue;
        }
        let start_plan = provision::start_plan(ctx, &sb.meta)?;
        provision::before_start(ctx, &sb);
        let mut step = p.step(n, "starting");
        let started = sandbox::start(&ctx.vm, &sb, &start_plan, &mut |e| {
            if let Event::Pull(pull) = e {
                step.detail(&pull.to_string());
            }
        });
        match started {
            Ok(()) => step.done_as(&format!("Started {n}")),
            Err(e) => {
                step.fail();
                return Err(e);
            }
        }
        provision::print_egress_warnings(ctx, &sb);
    }
    Ok(0)
}

pub fn stop<R: Runner>(ctx: &mut Ctx<R>, names: &[String], output: &OutputArgs) -> Result<i32> {
    let mut report = Report::new(output);
    let result = names.iter().try_for_each(|n| {
        let sb = sandbox::get(&ctx.vm, n)?;
        stop_quietly(ctx, &sb)?;
        report.did(ctx, "Stopped", sb.name())
    });
    report.finish(ctx, result)?;
    Ok(0)
}

/// What a command did to sandboxes: a line each as it goes (`Stopped a`), or with `--json` or
/// `--format`, sbx's list of `{action, resource, name}` at the end.
struct Report<'a> {
    output: &'a OutputArgs,
    done: Vec<Done>,
}

/// `prune --dry-run --json`, in sbx's shape: its `would_remove` and `skipped_unknown_stop`
/// (always empty: smolvm always knows a machine's state), then smolbento's leftover units.
#[derive(serde::Serialize)]
struct DryRun<'a> {
    would_remove: Vec<WouldRemove>,
    skipped_unknown_stop: [(); 0],
    host_services: &'a [String],
}

/// sbx's keys, less `stopped_at`, which smolvm doesn't record.
#[derive(serde::Serialize)]
struct WouldRemove {
    name: String,
    agent: String,
    /// `HOST:GUEST[:ro]`, every host mount (`Meta::mounts`). Left out when empty, as sbx 0.55.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    mounts: Vec<String>,
    /// The `sbx.workspaces` labels.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    workspaces: Vec<String>,
}

impl WouldRemove {
    fn of(sb: &Sandbox) -> Self {
        Self {
            name: sb.name().to_string(),
            agent: sb.meta.agent.clone(),
            mounts: sb.meta.mount_args(),
            workspaces: sb.meta.workspaces.clone(),
        }
    }
}

impl<'a> Report<'a> {
    fn new(output: &'a OutputArgs) -> Self {
        Self {
            output,
            done: Vec::new(),
        }
    }

    /// `verb` is `Stopped` or `Removed`.
    fn did<R: Runner>(&mut self, ctx: &Ctx<R>, verb: &str, name: &str) -> Result<()> {
        if !self.output.is_table() {
            self.done.push(Done {
                action: verb.to_lowercase(),
                resource: "sandbox",
                name: name.to_string(),
            });
        } else {
            writeln!(&ctx.out, "{verb} sandbox {name}")?;
        }
        Ok(())
    }

    /// Prints the list (structured output only), also when the command failed partway: what it
    /// did before failing is done. Then passes `result` on.
    fn finish<R: Runner>(self, ctx: &Ctx<R>, result: Result<()>) -> Result<()> {
        if let Some(text) = self.output.structured(&self.done)? {
            write!(&ctx.out, "{text}")?;
        }
        result
    }
}

/// Stops `sb` if it's running and forgets its sessions.
pub(crate) fn stop_sandbox<R: Runner>(ctx: &Ctx<R>, sb: &Sandbox) -> Result<()> {
    stop_quietly(ctx, sb)?;
    writeln!(&ctx.out, "Stopped sandbox {}", sb.name())?;
    Ok(())
}

fn stop_quietly<R: Runner>(ctx: &Ctx<R>, sb: &Sandbox) -> Result<()> {
    if sb.is_running() {
        provision::stop(ctx, sb)?;
    }
    session::clear(&ctx.paths.sessions(), sb.name());
    Ok(())
}

/// Deletes a sandbox and its per-sandbox policy; `forget_secrets` also drops its own secrets.
fn delete_sandbox<R: Runner>(ctx: &Ctx<R>, sb: &Sandbox, forget_secrets: bool) -> Result<()> {
    delete_keeping_remote(ctx, sb, forget_secrets)?;
    if !crate::kits::volume::kept(&ctx.paths.volumes(), Some(sb.name()))?.is_empty() {
        eprintln!(
            "Kept {0}'s volumes for a sandbox of the same name\n  to delete them: bento volume rm \
             $(bento volume ls -q --sandbox {0})",
            sb.name()
        );
    }
    let mut repos: Vec<String> = sb.meta.cloned_repos().into_iter().map(|c| c.top).collect();
    // Every extra clone is one of its workspaces; `remove_remote` takes only smolbento's own.
    if sb.meta.clones_unreadable {
        repos.extend(
            (sb.meta.workspaces.iter())
                .map(|w| Workspace::from_label(w).path.display().to_string()),
        );
    }
    for repo in repos {
        // Best effort: the host repo may be gone.
        let _ = clone::remove_remote(Path::new(&repo), sb.name());
    }
    Ok(())
}

/// `delete_sandbox` without removing the `--clone` remote: `run --rm` keeps it, so the commits
/// fetched when the agent exits survive.
pub(crate) fn delete_keeping_remote<R: Runner>(
    ctx: &Ctx<R>,
    sb: &Sandbox,
    forget_secrets: bool,
) -> Result<()> {
    delete_machine(ctx, sb, false)?;
    // tck: dockerd@1/storage-removed-with-sandbox
    if let Err(e) = crate::kits::volume::remove_all(&ctx.paths.docker_stores(), sb.name()) {
        // The next sandbox of this name deletes them.
        crate::warning!("deleting the Docker data of {}: {e:#}", sb.name());
    }
    super::secret::forget_sandbox(ctx, sb.name(), forget_secrets)
}

/// Deletes the machine and what serves it; the sandbox's policy rules and secrets stay.
/// `keeps_docker`: its Docker store is kept too (`recreate`).
fn delete_machine<R: Runner>(ctx: &Ctx<R>, sb: &Sandbox, keeps_docker: bool) -> Result<()> {
    // Its volumes outlive it, and only a stop promises to write them out.
    let outlive = |v: &sandbox::labels::VolumeMount| {
        v.disk.is_some() && (keeps_docker || !v.is_engine_store())
    };
    if sb.is_running()
        && sb.meta.volumes.iter().any(outlive)
        && let Err(e) = ctx.vm.stop(&sb.machine)
    {
        crate::warning!(
            "stopping {} first: {e:#}; its volumes may miss the last writes",
            sb.name()
        );
    }
    ctx.vm.delete(&sb.machine)?;
    // The units serving its sockets go with it.
    if let Err(e) = ctx.services.remove(sb.name()) {
        crate::warning!("removing the host services of {}: {e:#}", sb.name());
    }
    session::clear(&ctx.paths.sessions(), sb.name());
    // An attached session's count of opened URLs, which no unit owns.
    let socket = crate::bridge::host_socket(sb.name());
    let _ = std::fs::remove_file(crate::bridge::opens_file(&socket));
    if let Err(e) = crate::egress::forget(&ctx.paths, sb.name()) {
        crate::warning!("removing the egress state of {}: {e:#}", sb.name());
    }
    Ok(())
}

pub(crate) fn remove<R: Runner>(ctx: &Ctx<R>, sb: &Sandbox, forget_secrets: bool) -> Result<()> {
    delete_sandbox(ctx, sb, forget_secrets)?;
    writeln!(&ctx.out, "Removed sandbox {}", sb.name())?;
    Ok(())
}

/// What a removal question adds for clones: their commits, and the fetched `sandbox-<name>/`
/// branches, go with them.
pub(super) fn clone_note(targets: &[&Sandbox]) -> &'static str {
    if (targets.iter()).all(|sb| sb.meta.cloned_repos().is_empty()) {
        return "";
    }
    " Commits made in a clone are lost, unless a branch of your own has them."
}

/// `targets` with forks before parents, so smolvm never refuses a parent for its live forks.
fn forks_first(mut targets: Vec<&Sandbox>) -> Vec<&Sandbox> {
    targets.sort_by_key(|sb| sb.meta.fork_of.is_none());
    targets
}

/// Fails when `sb` has forks that aren't being removed with it.
pub(crate) fn check_no_forks(sb: &Sandbox, all: &[Sandbox], removing: &[&str]) -> Result<()> {
    let forks = remaining_forks(sb, all, removing);
    if !forks.is_empty() {
        bail!(
            "{} has forks; remove its forks first: {}",
            sb.name(),
            forks.join(", ")
        );
    }
    Ok(())
}

/// Forks of `sb` that aren't being removed with it.
fn remaining_forks<'a>(sb: &Sandbox, all: &'a [Sandbox], removing: &[&str]) -> Vec<&'a str> {
    all.iter()
        .filter(|f| f.meta.fork_of.as_deref() == Some(sb.name()) && !removing.contains(&f.name()))
        .map(Sandbox::name)
        .collect()
}

/// `rm` and `env rm` take running sandboxes only with `--force`, as sbx 0.55.
pub(super) fn check_stopped(running: &[&str], force: bool) -> Result<()> {
    if force || running.is_empty() {
        return Ok(());
    }
    bail!(
        "still running: {}\n  try: bento stop {}, or --force to remove while running",
        running.join(", "),
        running.join(" ")
    )
}

pub fn rm<R: Runner>(ctx: &mut Ctx<R>, a: &RmArgs) -> Result<i32> {
    // First, so it happens even when a name isn't found: that is how leftovers of a sandbox
    // deleted with `smolvm machine delete` get cleaned by naming it.
    let all = sandbox::list(&ctx.vm)?;
    provision::sweep_orphans_among(ctx, &all);
    let targets: Vec<&Sandbox> = if a.all {
        // Other setups and the builder share the smolvm home: removed only when named.
        all.iter()
            .filter(|sb| sb.in_setup(&ctx.paths) && !name::is_internal(sb.name()))
            .collect()
    } else {
        if a.sandboxes.is_empty() {
            bail!("specify sandboxes to remove, or --all");
        }
        // Each once, however often it's named.
        let mut seen = HashSet::new();
        (a.sandboxes.iter())
            .filter(|n| seen.insert(*n))
            .map(|n| sandbox::pick(&all, n))
            .collect::<Result<_>>()?
    };
    let mut report = Report::new(&a.output);
    if targets.is_empty() {
        if a.output.is_table() {
            writeln!(&ctx.out, "No sandboxes found")?;
        }
        report.finish(ctx, Ok(()))?;
        return Ok(0);
    }
    let names: Vec<&str> = targets.iter().map(|sb| sb.name()).collect();
    for sb in &targets {
        check_no_forks(sb, &all, &names)?;
    }
    let running: Vec<&str> = (targets.iter().filter(|sb| sb.is_running()))
        .map(|sb| sb.name())
        .collect();
    check_stopped(&running, a.force)?;
    let question = format!("Remove {}?{}", names.join(", "), clone_note(&targets));
    confirm(ctx, &question, a.force)?;
    let result = forks_first(targets).into_iter().try_for_each(|sb| {
        delete_sandbox(ctx, sb, true)?;
        report.did(ctx, "Removed", sb.name())
    });
    report.finish(ctx, result)?;
    Ok(0)
}

/// Unix seconds before which `until=` matches. Accepts RFC 3339 or a duration ago (`24h`).
pub(crate) fn cutoff(filters: &[String], now: i64) -> Result<Option<i64>> {
    let mut cutoff = None;
    for f in filters {
        let Some(v) = f.strip_prefix("until=") else {
            bail!("unsupported filter '{f}'; only until=<timestamp|duration> is supported");
        };
        let t = match humantime::parse_rfc3339_weak(v) {
            Ok(t) => t.duration_since(UNIX_EPOCH)?.as_secs() as i64,
            Err(_) => {
                let d = humantime::parse_duration(v)
                    .with_context(|| format!("invalid until value '{v}'"))?;
                // Saturating: a huge duration means "older than ever", not a future cutoff.
                now.saturating_sub(i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            }
        };
        cutoff = Some(t);
    }
    Ok(cutoff)
}

pub fn prune<R: Runner>(ctx: &mut Ctx<R>, a: &PruneArgs) -> Result<i32> {
    let cutoff = cutoff(&a.filter, ctx.now)?;
    let all = sandbox::list(&ctx.vm)?;
    let targets: Vec<&Sandbox> = all
        .iter()
        .filter(|sb| !sb.is_running() && sb.in_setup(&ctx.paths) && !name::is_internal(sb.name()))
        .filter(|sb| cutoff.is_none_or(|c| sb.meta.created < c))
        .collect();
    // A parent whose forks stay can't be deleted. One pass is enough while forks can't be forked
    // (`check_forkable`): a skipped parent is never itself a fork that keeps another target.
    let names: Vec<&str> = targets.iter().map(|sb| sb.name()).collect();
    let (skipped, targets): (Vec<&Sandbox>, Vec<&Sandbox>) = targets
        .into_iter()
        .partition(|sb| !remaining_forks(sb, &all, &names).is_empty());
    let targets = forks_first(targets);
    // Units of sandboxes deleted with `smolvm machine delete`: leftovers, not sandboxes.
    let orphans = provision::orphans_among(ctx, &all);
    // --json and --format describe the dry-run listing only, and print nothing else.
    if !a.output.is_table() {
        if !a.dry_run {
            bail!(
                "--format describes the --dry-run listing; pass --dry-run to preview removals, \
                 or run the prune without --format\n  try: bento prune --dry-run --format json"
            );
        }
        let doc = DryRun {
            would_remove: targets.iter().map(|sb| WouldRemove::of(sb)).collect(),
            skipped_unknown_stop: [],
            host_services: &orphans,
        };
        write!(
            &ctx.out,
            "{}",
            a.output.structured(&doc)?.unwrap_or_default()
        )?;
        return Ok(0);
    }
    for sb in &skipped {
        writeln!(&ctx.out, "{} has forks; skipped", sb.name())?;
    }
    if targets.is_empty() && orphans.is_empty() {
        writeln!(&ctx.out, "Nothing to prune")?;
        return Ok(0);
    }
    if a.dry_run {
        for sb in &targets {
            writeln!(&ctx.out, "Would remove {}", sb.name())?;
        }
        for name in &orphans {
            writeln!(&ctx.out, "Would remove {name} (leftover host services)")?;
        }
        return Ok(0);
    }
    if !targets.is_empty() {
        confirm(
            ctx,
            &format!(
                "Remove {} stopped sandbox(es)?{}",
                targets.len(),
                clone_note(&targets)
            ),
            a.force,
        )?;
        for sb in &targets {
            // Checked again: the question may have been open for a while.
            let Some(_lock) = provision::lock_stopped(ctx, sb.name())? else {
                writeln!(&ctx.out, "{} is no longer stopped; skipped", sb.name())?;
                continue;
            };
            remove(ctx, sb, true)?;
        }
    }
    for name in provision::sweep_orphans(ctx) {
        writeln!(&ctx.out, "Removed {name} (leftover host services)")?;
    }
    Ok(0)
}

/// Resets smolbento to a freshly installed state, as `sbx reset` does: every sandbox, the SSH config
/// block, background services, settings, policy, templates, kits, skills and caches, stored secrets
/// unless `--preserve-secrets`, and last `~/.smolbento` (smolvm's state and the downloaded smolvm, which
/// does the deleting before that).
pub fn reset<R: Runner>(ctx: &mut Ctx<R>, a: &ResetArgs) -> Result<i32> {
    // A home the user chose may hold their own files: only the smolvm in it goes.
    let chosen = ctx.smolvm.home != crate::smolvm::locate::default_home(&ctx.env)?;
    let home = if chosen {
        ctx.smolvm.home.join("engine")
    } else {
        ctx.smolvm.home.clone()
    };
    confirm(
        ctx,
        &format!(
            "Reset smolbento to a freshly installed state? This removes every sandbox \
             (with any commits made in a clone), {} \
             (smolvm's state and the downloaded smolvm), settings and network policy, templates, kits and skills, the SSH config \
             block, background services, and stored secrets (unless --preserve-secrets)",
            home.display()
        ),
        a.force,
    )?;
    let all = sandbox::list(&ctx.vm)?;
    for sb in forks_first(all.iter().collect()) {
        remove(ctx, sb, !a.preserve_secrets)?;
    }
    provision::sweep_orphans(ctx);
    if let Some(home) = ctx.env.get("HOME") {
        super::setup::remove_block(&std::path::Path::new(home).join(".ssh"))?;
    }
    let _ = std::fs::remove_dir_all(ctx.paths.sessions());
    // A store that won't go must not keep the secrets from being forgotten.
    let wiped = crate::skills::store::Store::new(&ctx.paths).wipe();
    if !a.preserve_secrets {
        super::secret::forget_all(ctx)?;
    }
    wiped?;
    let keep = if a.preserve_secrets {
        vec![ctx.paths.secrets_file(), ctx.paths.secret_values_file()]
    } else {
        Vec::new()
    };
    for dir in [&ctx.paths.cache, &ctx.paths.data, &ctx.paths.config] {
        remove_tree(dir, &keep)?;
    }
    remove_tree(&home, &[])?;
    if chosen {
        writeln!(
            &ctx.out,
            "Kept {}: it's your smolvm.home. Delete it if it holds nothing else.",
            ctx.smolvm.home.display()
        )?;
    }
    Ok(0)
}

/// Removes `dir` and everything in it but the files in `keep` (and the directories holding them).
fn remove_tree(dir: &std::path::Path, keep: &[std::path::PathBuf]) -> Result<()> {
    if !keep.iter().any(|k| k.starts_with(dir)) {
        return match std::fs::remove_dir_all(dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(e).with_context(|| format!("removing {}", dir.display()))
            }
            _ => Ok(()),
        };
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    for e in entries.flatten() {
        let p = e.path();
        if keep.contains(&p) {
            continue;
        }
        if p.is_dir() {
            remove_tree(&p, keep)?;
        } else {
            std::fs::remove_file(&p).with_context(|| format!("removing {}", p.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "lifecycle_tests.rs"]
mod tests;

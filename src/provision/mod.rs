//! Glue between sandboxes and the policy and secrets: what each start and create gets.

pub mod builder;
mod services;

pub(crate) use services::service_kinds;
pub use services::{
    orphan_services, orphans_among, refresh_services, restart_egress, sweep_orphans,
    sweep_orphans_among,
};
use services::{plan_services, sync_services};

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use crate::bridge;
use crate::ctx::Ctx;
use crate::host_service::Kind;
use crate::kits::apply::apply;
use crate::kits::host_mount;
use crate::kits::resolve::Plan;
use crate::kits::volume;
use crate::policy::{Decision, Mode, Policy, Rule, compile};
use crate::sandbox::labels::KitRecord;
use crate::sandbox::{self, CloneStep, CreateRequest, Meta, Sandbox, StartPlan, name};
use crate::secrets::{SecretsFile, Source, resolve::start_env};
use crate::smolvm::{Credential, NetworkSpec, PortMap, Runner};
use crate::ssh_agent as agent;
use crate::workspace::{Workspace, clone};

/// Hosts of the given services' credentials.
pub fn credential_hosts(secrets: &SecretsFile, services: &[String]) -> Vec<String> {
    let mut hosts: Vec<String> = services
        .iter()
        .filter_map(|s| secrets.service(s))
        .flat_map(|s| s.hosts)
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

/// One smolvm credential per env var of each service.
pub fn credentials(secrets: &SecretsFile, services: &[String]) -> Result<Vec<Credential>> {
    let mut out = Vec::new();
    for name in services {
        let s = secrets
            .service(name)
            .with_context(|| format!("unknown secret service '{name}'"))?;
        if s.hosts.is_empty() && !s.env_vars.is_empty() {
            bail!("secret service '{name}' has no hosts to send its value to");
        }
        for var in &s.env_vars {
            out.push(Credential {
                env_var: var.clone(),
                hosts: s.hosts.clone(),
                headers: s.headers.clone(),
                ..Default::default()
            });
        }
    }
    Ok(out)
}

/// Network and secret values for starting the sandbox `meta` describes: its credentials came from
/// `meta.secrets`, cover `meta.credential_hosts` and use `meta.credential_env` (all recorded at
/// create). Install-only credentials (`meta.credential_install`) are left out, and install-phase
/// kit rules an interrupted create or `kit add` left are removed first.
pub fn start_plan<R: Runner>(ctx: &Ctx<R>, meta: &Meta) -> Result<StartPlan> {
    plan_for(ctx, meta, false)
}

/// `start_plan` for a create's first start, which also passes the install-only credentials and
/// keeps the install-phase rules (this create's kits') for its install hooks.
pub fn first_start_plan<R: Runner>(ctx: &Ctx<R>, meta: &Meta) -> Result<StartPlan> {
    plan_for(ctx, meta, true)
}

#[tracing::instrument(name = "start_plan", skip_all, fields(sandbox = %meta.name, install))]
fn plan_for<R: Runner>(ctx: &Ctx<R>, meta: &Meta, install: bool) -> Result<StartPlan> {
    let sandbox = meta.name.as_str();
    // Before the network is compiled, and before the guest runs: the egress process reads the
    // policy on its next connection.
    if !install {
        drop_stale_kit_rules(ctx, sandbox, &meta.rec.kits)?;
    }
    // Kit storage is smolbento's own, under a data directory that may itself be a link.
    let kit_storage = ctx.paths.kit_host_mounts();
    for host in meta.mounts().into_iter().filter_map(|m| m.host) {
        if !host.starts_with(&kit_storage) {
            crate::workspace::check_not_moved(&host)?;
        }
    }
    // Like create (and sbx after `policy reset`), a start needs a chosen policy.
    let policy = ensure_policy(ctx)?;
    let secrets = SecretsFile::load(&ctx.paths)?;
    let network = compile::network_of(&policy, meta);
    let (mut env, remove, egress) = match &meta.egress {
        // Secret values stay with bento's interceptor; smolvm gets only its token.
        Some(label) => (
            vec![(
                "SMOLVM_INTERCEPTOR_TOKEN".to_string(),
                crate::egress::token(&ctx.paths, sandbox)?,
            )],
            Vec::new(),
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], label.port))),
        ),
        None if meta.rec.egress_unreadable => bail!(
            "{sandbox}: its sbx.egress label is unreadable; recreate it (bento rm {sandbox}, then bento create …)"
        ),
        // A hosted sandbox whose label was removed: smolvm holds no bindings for its credentials.
        None if !meta.rec.credential_env.is_empty() && meta.rec.no_credential_bindings => bail!(
            "{sandbox} has no sbx.egress label but was created for hosted egress (smolvm holds no credential bindings); recreate it"
        ),
        None => {
            let (env, remove) = start_env(&secrets, meta, ctx.store.as_ref(), install);
            (env, remove, None)
        }
    };
    let clones = (meta.cloned_repos().into_iter().enumerate())
        .map(|(n, c)| {
            let repo = Path::new(&c.top);
            let read =
                || -> Result<_> { Ok((clone::worktree_head(repo)?, clone::copied_remotes(repo)?)) };
            let (head, remotes) = read().unwrap_or_else(|e| {
                crate::warning!(
                    "reading the host repo {} for {sandbox}: {e:#}; its remotes aren't copied",
                    c.top
                );
                (None, Vec::new())
            });
            CloneStep {
                dir: c.dir,
                source: clone::source_mount(n),
                head,
                remotes,
            }
        })
        .collect();
    // shortcut: the port is free now and smolvm binds it later, so another program can take it
    // in between; closing that needs smolvm to pick the port and report it.
    let display_port = (meta.rec.display)
        .then(crate::sandbox::options::free_port)
        .transpose()?;
    env.extend(
        display_port
            .into_iter()
            .flat_map(crate::sandbox::display_env),
    );
    Ok(StartPlan {
        network,
        env,
        remove,
        egress,
        clones,
        display_port,
        branchable: meta.forkable() && ctx.settings.bool("fork.enabled")?,
        new_volumes: Vec::new(),
        guest_tools: engine_file(ctx, "agent-rootfs"),
        kit: None,
    })
}

/// A file smolvm comes with, beside its program.
fn engine_file<R: Runner>(ctx: &Ctx<R>, name: &str) -> PathBuf {
    ctx.smolvm.bin.with_file_name(name)
}

/// `start_if_stopped` with this context's plan.
pub fn ensure_running<R: Runner>(ctx: &Ctx<R>, sb: &mut Sandbox) -> Result<()> {
    let meta = sb.meta.clone();
    start_if_stopped(ctx, sb, || start_plan(ctx, &meta))
}

/// Starts `sb` if it's stopped, with `before_start` before and its egress warnings after; also
/// brings the sandbox's host service units up to date and sweeps the leftovers of removed
/// sandboxes. `plan` is only called for a start.
pub(crate) fn start_if_stopped<R: Runner>(
    ctx: &Ctx<R>,
    sb: &mut Sandbox,
    plan: impl FnOnce() -> Result<StartPlan>,
) -> Result<()> {
    sb.check_finished()?;
    // Being stopped: what it read as running won't be for long.
    if sb.is_running() && crate::config::try_lock(&stop_lock(ctx, sb))?.is_none() {
        wait_for_stop(ctx, sb)?;
    }
    sweep_orphans(ctx);
    let _lock = if sb.is_running() {
        None
    } else {
        Some(lock_start(ctx, sb)?)
    };
    // Under the lock: launchd fails one of two registrations of a unit at the same time.
    refresh_services(ctx, sb);
    if sb.is_running() {
        return Ok(());
    }
    before_start(ctx, sb);
    sandbox::ensure_running(&ctx.vm, sb, plan)?;
    print_egress_warnings(ctx, sb);
    Ok(())
}

/// Lets one command at a time start `sb`, until the lock is dropped: a second one would run its
/// setup and startup hooks again beside the first. Reads `sb` again, as another command may have
/// started it by now.
pub(crate) fn lock_start<R: Runner>(ctx: &Ctx<R>, sb: &mut Sandbox) -> Result<std::fs::File> {
    let lock = crate::config::lock(&start_lock(ctx, sb.name()))?;
    // smolvm refuses a start until the stop is done.
    wait_for_stop(ctx, sb)?;
    Ok(lock)
}

/// Waits for a stop going on, then reads `sb` again.
fn wait_for_stop<R: Runner>(ctx: &Ctx<R>, sb: &mut Sandbox) -> Result<()> {
    drop(crate::config::lock(&stop_lock(ctx, sb))?);
    *sb = sandbox::get(&ctx.vm, sb.name())?;
    Ok(())
}

/// Keeps `name` from being started while it's removed. `None` when it's no longer a stopped
/// sandbox: another command is creating or starting it, has started it, or has removed it.
pub(crate) fn lock_stopped<R: Runner>(ctx: &Ctx<R>, name: &str) -> Result<Option<std::fs::File>> {
    let Some(lock) = crate::config::try_lock(&start_lock(ctx, name))? else {
        return Ok(None);
    };
    let stopped = sandbox::find(&ctx.vm, name)?.is_some_and(|sb| !sb.is_running());
    Ok(stopped.then_some(lock))
}

fn start_lock<R: Runner>(ctx: &Ctx<R>, name: &str) -> std::path::PathBuf {
    ctx.paths.cache.join("starts").join(name)
}

fn stop_lock<R: Runner>(ctx: &Ctx<R>, sb: &Sandbox) -> std::path::PathBuf {
    ctx.paths.cache.join("stops").join(sb.name())
}

/// Stops `sb`; a command that wants it running waits for this. It doesn't wait for a start going
/// on, whose hooks may hang.
pub(crate) fn stop<R: Runner>(ctx: &Ctx<R>, sb: &Sandbox) -> Result<()> {
    let _lock = crate::config::lock(&stop_lock(ctx, sb))?;
    ctx.vm.stop(&sb.machine)
}

/// Stops `sb` when a command is done with it, unless another one needs it: a live session, a
/// `run -d`, or a start going on.
pub(crate) fn stop_idle<R: Runner>(ctx: &Ctx<R>, sb: &Sandbox) {
    let stop = || -> Result<()> {
        let Some(_no_start) = crate::config::try_lock(&start_lock(ctx, sb.name()))? else {
            return Ok(());
        };
        // Checked under it: a command registers its session, then waits for this lock.
        let _lock = crate::config::lock(&stop_lock(ctx, sb))?;
        if sandbox::session::idle(&ctx.paths.sessions(), sb.name()) {
            ctx.vm.stop(&sb.machine)?;
        }
        Ok(())
    };
    if let Err(e) = stop() {
        crate::warning!("stopping sandbox {}: {e:#}", sb.name());
    }
}

/// What a stopped sandbox needs before its start: the stale unresolved-secrets list removed
/// (the restarted process writes a new one), its egress process restarted, and new host ports for
/// the ones that were picked.
pub(crate) fn before_start<R: Runner>(ctx: &Ctx<R>, sb: &Sandbox) {
    let _ = std::fs::remove_file(crate::egress::unresolved_file(&ctx.paths, sb.name()));
    restart_egress(ctx, sb);
    // Only warns: the start then binds the ports it had, which may still be free.
    if let Err(e) = sandbox::repick_ports(&ctx.vm, sb) {
        crate::warning!("{}: picking new host ports: {e:#}", sb.name());
    }
}

/// Prints `egress_warnings` and `registry_warning`, as every start does after the sandbox is up.
pub(crate) fn print_egress_warnings<R: Runner>(ctx: &Ctx<R>, sb: &Sandbox) {
    let secrets = SecretsFile::load(&ctx.paths).unwrap_or_default();
    if let Some(w) = wait_for_secrets(ctx, sb, &secrets) {
        crate::warning!("{w}");
    }
    for w in egress_warnings(ctx, sb.name()) {
        crate::warning!("{w}");
    }
    if let Some(w) = registry_warning(&secrets, sb.name(), sb.meta.egress.is_some()) {
        crate::warning!("{w}");
    }
}

/// The registry logins `sandbox` goes without: only a hosted sandbox's egress process adds them.
fn registry_warning(secrets: &SecretsFile, sandbox: &str, hosted: bool) -> Option<String> {
    if hosted || name::is_internal(sandbox) {
        return None;
    }
    let hosts: Vec<String> = secrets
        .sandbox_logins(sandbox)
        .into_iter()
        .map(|r| r.host)
        .collect();
    (!hosts.is_empty()).then(|| {
        format!(
            "registry logins for {} aren't used with network.egress=smolvm",
            hosts.join(", ")
        )
    })
}

/// Starts `sb`'s egress process if it isn't running and gives it a moment to read the ref and
/// command secrets, so `egress_warnings` has its report. A warning when they take longer.
fn wait_for_secrets<R: Runner>(
    ctx: &Ctx<R>,
    sb: &Sandbox,
    secrets: &SecretsFile,
) -> Option<String> {
    let port = sb.meta.egress.as_ref()?.port;
    let names = crate::secrets::resolve::unresolved(secrets, &sb.meta, &[]);
    if names.is_empty() {
        return None;
    }
    let file = crate::egress::unresolved_file(&ctx.paths, sb.name());
    // Its socket starts it on the first connection.
    let up = std::net::TcpStream::connect(("127.0.0.1", port)).is_ok();
    let end = Instant::now() + SECRETS_WAIT;
    while up && !file.exists() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    (up && !file.exists()).then(|| {
        format!(
            "{}'s secrets are still being read ({}); requests using a secret wait until they are",
            sb.name(),
            names.join(", ")
        )
    })
}

/// How long a start waits for the egress process to read its secrets.
const SECRETS_WAIT: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 5 });

/// What the egress process of `sandbox` reported it couldn't resolve, as warnings.
fn egress_warnings<R: Runner>(ctx: &Ctx<R>, sandbox: &str) -> Vec<String> {
    let file = crate::egress::unresolved_file(&ctx.paths, sandbox);
    let log = ctx.paths.egress(sandbox).join("egress.log");
    let text = std::fs::read_to_string(file).unwrap_or_default();
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|name| {
            format!(
                "{sandbox}'s egress process couldn't read the {name} secret; requests using it \
                 will fail. {} says why. The process doesn't get your shell's environment: use a \
                 source that doesn't need it, or create the sandbox with network.egress=smolvm",
                log.display()
            )
        })
        .collect()
}

/// sbx 0.54's question when no network policy is chosen yet, word for word.
pub(crate) const POLICY_PROMPT: &str = "  Choose the network policy for sandboxes
    1. Open   all network traffic allowed, no restrictions
    2. Balanced   default deny, with common dev sites allowed
    3. Locked Down   all network traffic blocked unless you allow it
  Choice [1-3, default 2]: ";

/// Whether `name` may get hosted egress, as known before its kits are resolved: the setting, and a
/// service manager for its egress unit. Its kits can still make it fall back (see `prepare_create`).
pub fn may_host<R: Runner>(ctx: &Ctx<R>, name: &str) -> Result<bool> {
    Ok(crate::egress::hosted(&ctx.settings, name)? && ctx.services.plan(name).is_some())
}

/// The policy, asking for a network policy the first time one is needed (sbx behaviour).
pub fn ensure_policy<R: Runner>(ctx: &Ctx<R>) -> Result<Policy> {
    let policy = Policy::load(&ctx.paths)?;
    if policy.mode.is_some() {
        return Ok(policy);
    }
    if !ctx.can_prompt() {
        bail!(
            "no network policy chosen yet; run `bento policy init allow-all|balanced|deny-all` first"
        );
    }
    // A question, not command output: stderr, as sbx asks it, so stdout stays clean.
    let mut err = std::io::stderr().lock();
    write!(err, "{POLICY_PROMPT}")?;
    err.flush()?;
    drop(err);
    let line = ctx.read_line()?;
    let mode = match line.trim() {
        "1" | "allow-all" => Mode::AllowAll,
        "" | "2" | "balanced" => Mode::Balanced,
        "3" | "deny-all" => Mode::DenyAll,
        other => bail!("'{other}' isn't 1, 2 or 3"),
    };
    // Another command may have chosen one while this one asked.
    Policy::update(&ctx.paths, |p| {
        p.mode.get_or_insert(mode);
        Ok(p.clone())
    })
}

/// What `req`'s `--static-mcp` attaches, if given; `builtin` says the agent is a built-in one,
/// not a workload kit. An error is the selection's: an unknown or invalid server, an agent without
/// MCP support, a secret that isn't set. The CLI also calls this before it loads any kit.
pub fn mcp_attachment<R: Runner>(
    ctx: &Ctx<R>,
    req: &CreateRequest,
    builtin: bool,
) -> Result<Option<crate::mcp::Attachment>> {
    let Some(selection) = &req.mcp else {
        return Ok(None);
    };
    let secrets = SecretsFile::load(&ctx.paths)?;
    crate::mcp::attach(
        &crate::mcp::McpFile::load(&ctx.paths)?,
        selection,
        builtin.then_some(req.agent.as_str()),
        &|secret| secrets.global_entry(secret).is_some(),
    )
    .map(Some)
}

/// A clone is a whole repo in an empty guest volume, so nothing may be mounted inside it or around
/// it, another clone included. No writable host mount may hold a cloned repo or sit inside one (or
/// its git dir, outside the top for a linked worktree): that would leave it live.
fn check_clone_overlaps(req: &CreateRequest) -> Result<()> {
    let clones = req.clones();
    for (i, (_, dir)) in clones.iter().enumerate() {
        for (_, other) in &clones[i + 1..] {
            let (a, b) = (Path::new(dir), Path::new(other));
            if a.starts_with(b) || b.starts_with(a) {
                bail!("--clone: {other} overlaps the clone at {dir}");
            }
        }
    }
    let is_clone = |w: &Workspace| clones.iter().any(|(c, _)| c.top == w.path);
    // The other mounts' guest paths, with their host path when writable.
    let others = (req.workspaces.iter().skip(1))
        .filter(|w| !is_clone(w))
        .map(|w| {
            (
                PathBuf::from(w.guest()),
                (!w.read_only).then(|| w.path.clone()),
            )
        })
        .chain(
            (req.host_mounts.iter())
                .map(|(host, guest)| (PathBuf::from(guest), Some(host.clone()))),
        );
    // A `:ro` workspace would be writable through a writable folder around it.
    let read_only: Vec<&Path> = (req.workspaces.iter())
        .filter(|w| w.read_only)
        .map(|w| w.path.as_path())
        .collect();
    for (guest, host) in others {
        if let Some(host) = &host
            && let Some(ro) = read_only.iter().find(|ro| ro.starts_with(host))
        {
            bail!(
                "--clone: {} is a writable mount that contains the read-only workspace {}",
                host.display(),
                ro.display()
            );
        }
        for (c, dir) in &clones {
            if let Some(host) = &host {
                if c.top.starts_with(host) {
                    bail!(
                        "--clone: {} is a writable mount that contains the cloned repo {}",
                        host.display(),
                        c.top.display()
                    );
                }
                if host.starts_with(&c.top) || host.starts_with(&c.git_dir) {
                    bail!(
                        "--clone: {} is a writable mount inside the cloned repo {}",
                        host.display(),
                        c.top.display()
                    );
                }
            }
            let dir = Path::new(dir);
            if guest.starts_with(dir) || dir.starts_with(&guest) {
                bail!(
                    "--clone: {} overlaps the clone at {}",
                    guest.display(),
                    dir.display()
                );
            }
        }
    }
    Ok(())
}

/// The services whose secret is a subscription login (`secret set --oauth`) that `kits` can use.
/// Warns about a kit that only takes an API key: the service refuses the login there.
fn logins(req: &CreateRequest, secrets: &SecretsFile, kits: Option<&Plan>) -> Vec<String> {
    let mut able = Vec::new();
    for c in kits.map_or(&[][..], |p| &p.merged.credentials) {
        let service = &c.req.service;
        let entry = secrets.entry_for(&req.name, None, service);
        // An inject-only credential has no mode: its kit is made for the login.
        if c.req.inject_only() || entry.is_none_or(|e| e.source != Source::Login) {
            continue;
        }
        // Codex's kit sends the secret to the login's own hosts. Others that take a login
        // (OpenCode's) want a credential file, which we don't write.
        let sent = |host: &String| c.req.inject.iter().any(|i| i.domain == *host);
        if (c.req.oauth.iter()).any(|o| o.resource_hosts.iter().any(sent)) {
            able.push(service.clone());
            continue;
        }
        crate::warning!(
            "kit {} needs an API key here, and your {service} secret is a subscription login; give \
             this sandbox a key with `bento secret set {service} --sandbox {}`",
            c.kit,
            req.name
        );
    }
    able
}

/// Fills a new sandbox's network, deny CIDRs and credentials from the policy and secrets, after
/// adding its `--deny-network` rules, and applies the resolved `kits` on top: their credentials
/// merge with the user's secrets and their rules join the policy, and their host mounts get a
/// `--mount` binding or a managed directory (made here). Returns the ids of the rules it added
/// (see `create`) and the kits' first-start steps.
#[tracing::instrument(name = "prepare_create", skip_all)]
pub fn prepare_create<R: Runner>(
    ctx: &Ctx<R>,
    req: &mut CreateRequest,
    deny_network: &[String],
    kits: Option<&Plan>,
) -> Result<(Vec<String>, Option<sandbox::KitFirstStart>)> {
    // Bad hosts fail before the policy prompt and before smolvm is asked for anything.
    let denies = crate::policy::notes::parse_create_denies(deny_network)?;
    // So do `--mount` paths no kit declares. The managed directories are made last.
    let workspaces: Vec<String> = req
        .workspaces
        .iter()
        .map(Workspace::guest)
        .chain(req.clone.as_ref().map(|c| c.top.display().to_string()))
        .collect();
    let host_dirs = host_mount::host_dirs(
        kits.map_or(&[], |p| &p.merged.host_mounts),
        &req.host_mounts,
        &workspaces,
        &ctx.paths.kit_host_mounts(),
    )?;
    req.host_mounts = host_dirs
        .iter()
        .map(|d| (d.host.clone(), d.guest.clone()))
        .collect();
    let (mut kit_volumes, mut new_volumes) = volume::plan(
        &ctx.paths.volumes(),
        &req.name,
        kits.map_or(&[], |p| &p.merged.volumes),
    )?;
    // tck: volume@1/retained-data-surfaced
    for v in (kit_volumes.iter()).filter(|v| v.disk.is_some()) {
        if !new_volumes.iter().any(|n| n.path() == v.path) {
            eprintln!(
                "Reusing {}'s kept volume {}, with its data",
                req.name, v.path
            );
        }
    }
    if kits.is_some_and(|p| p.merged.dockerd != sandbox::labels::Engine::Off)
        && ctx.settings.bool("docker.keepOnRecreate")?
        // `_builder`'s is a cache, made again with it.
        && !name::is_internal(&req.name)
    {
        // smolvm's default storage disk is 20 GiB.
        let size = u64::from(req.storage_gib.unwrap_or(20)) << 30;
        let (mounts, new) = volume::plan_engine(&ctx.paths.docker_stores(), &req.name, size)?;
        kit_volumes.extend(mounts);
        new_volumes.extend(new);
        // The order the disks are attached and mounted in.
        kit_volumes.sort_by(|a, b| a.path.cmp(&b.path));
        if kit_volumes.iter().filter(|v| v.disk.is_some()).count() > volume::MAX_DISKS {
            bail!(
                "a sandbox with Docker can have at most {} volumes",
                volume::MAX_DISKS - 2
            );
        }
    }
    (req.kit_volumes, req.new_volumes) = (kit_volumes, new_volumes);
    check_clone_overlaps(req)?;
    // So does a required SSH agent the host can't back. Before `apply`, whose install hooks
    // need to know whether they get the agent.
    for note in settle_agent(ctx, req, kits, bridge::ensure_private_dir)? {
        eprintln!("{note}");
    }
    settle_open_url(ctx, req, kits, bridge::ensure_private_dir)?;
    // Before the sandbox's environment is built, which names the session.
    req.rec.display = kits.is_some_and(|p| p.merged.display);
    let mut policy = ensure_policy(ctx)?;
    let secrets = SecretsFile::load(&ctx.paths)?;
    bind_user_secrets(req, &secrets)?;
    if !name::is_internal(&req.name) {
        // The services the kits declare a credential for get a mode, unless it's inject-only.
        let mut services: Vec<String> = kits
            .map(|p| {
                p.merged
                    .credentials
                    .iter()
                    .filter(|c| !c.req.inject_only())
                    .map(|c| c.req.service.clone())
                    .collect()
            })
            .unwrap_or_default();
        services.sort();
        services.dedup();
        let logins = logins(req, &secrets, kits);
        sandbox::env::apply(req, &services, &logins);
    }
    // Before the policy is saved or smolvm creates anything. A workload kit named like a built-in
    // agent isn't that agent.
    let attachment = mcp_attachment(ctx, req, kits.is_none_or(|p| p.workload.is_builtin_agent()))?;
    let mut added = Vec::new();
    let mut first_start = None;
    if let Some(plan) = kits {
        // In memory until the save below, so an error before it leaves the policy file alone.
        let (steps, ids) = apply(
            plan,
            req,
            &mut policy,
            &secrets,
            &*ctx.store,
            &ctx.paths.kit_cache(),
            &|| host_git_identity(ctx),
        )?;
        added.extend(ids.iter().cloned());
        first_start = Some(sandbox::KitFirstStart {
            steps,
            restart_without: req.rec.credential_install.clone(),
            rule_ids: ids,
            agent_backing: Some(crate::ssh_agent::filter::Backing::new(&ctx.paths, &ctx.env)),
            agent_socket: None,
        });
    }
    if let Some(mcp) = attachment {
        added.extend(attach_mcp(req, &mut policy, mcp, &mut first_start)?);
    }
    let hosted = egress_choice(ctx, req, kits)?;
    if !denies.is_empty() {
        added.extend(crate::policy::notes::add_create_denies(
            &mut policy,
            &req.name,
            &denies,
            &secrets,
            &req.rec.secrets,
            &req.rec.credential_hosts,
        )?);
    }
    let (label, skills_step) = plan_skills(ctx, req, kits)?;
    // Bundled skills come from kits, and kits always make a first start.
    debug_assert!(skills_step.is_none() || first_start.is_some());
    // The bundled skills step runs before every install hook and after the start's setup linked
    // the store (a store entry of the same name is then taken).
    if let Some(step) = skills_step
        && let Some(first) = first_start.as_mut()
    {
        first.steps.install.insert(0, step);
    }
    // The mountless directory, where exec starts: a kit workload's image may not have it. First,
    // ahead of the bundled skills step.
    if req.workspaces.is_empty()
        && let Some(first) = first_start.as_mut()
    {
        let dir = crate::util::sh_quote(&req.workdir());
        // No `user:` without a group: GNU chown refuses it for a numeric user.
        let owner = crate::util::sh_quote(req.rec.session_user().trim_end_matches(':'));
        first.steps.install.insert(
            0,
            crate::kits::apply::InstallStep {
                label: "the workspace directory".into(),
                kit: None,
                user: None,
                script: format!("mkdir -p {dir} && chown {owner} {dir}"),
                relay_stderr: false,
            },
        );
    }
    req.skills = (!label.dirs.is_empty()).then(|| crate::skills::Setup {
        store: crate::skills::store::Store::new(&ctx.paths).dir,
        label,
    });
    // After every check, so a refused create makes no directories or disks.
    host_mount::create_managed(&host_dirs)?;
    volume::allocate(&engine_file(ctx, "storage-template.ext4"), &req.new_volumes)?;
    // Created empty so it can be mounted; `off` mounts nothing.
    if req
        .skills
        .as_ref()
        .is_some_and(|s| s.label.shared != crate::skills::Shared::None)
    {
        crate::skills::store::Store::new(&ctx.paths).ensure()?;
    }
    if !added.is_empty() {
        // The last fallible step, so an error here leaves no rules for `create` to roll back.
        policy = policy.save_rules(&ctx.paths, &req.name, &added)?;
    }
    req.rec.host_access = compile::host_access(&policy, &req.name);
    req.network = compile::network(
        &policy,
        &req.name,
        &req.rec.credential_hosts,
        req.rec.host_access,
        hosted,
    );
    req.deny_cidrs = compile::deny_cidrs(&policy, &req.name, req.rec.host_access);
    for note in compile::install_deny_cidr_notes(&policy, &req.name, req.rec.host_access) {
        eprintln!("{note}");
    }
    if let Some(note) = host_access_note(&req.name, req.rec.host_access) {
        eprintln!("{note}");
    }
    if hosted {
        req.egress = Some(crate::egress::prepare(
            &ctx.paths,
            &req.name,
            &req.credentials,
        )?);
    } else if let Some(note) = header_note(&req.credentials) {
        crate::warning!("{note}");
    }
    Ok((added, first_start))
}

/// Binds the user's secrets for `req.name` as its credentials, with the builder's registry
/// logins (`req.rec.registries`).
fn bind_user_secrets(req: &mut CreateRequest, secrets: &SecretsFile) -> Result<()> {
    // Internal sandboxes run untrusted code (a kit's build steps): no secrets, not even as
    // placeholders. The builder only binds stored registry hosts (`req.registries`) below.
    let services: Vec<String> = if name::is_internal(&req.name) {
        Vec::new()
    } else {
        secrets
            .services_for(&req.name)
            .into_iter()
            // One without a variable is only for the kits that ask for it.
            .filter(|s| secrets.service(s).is_some_and(|v| !v.env_vars.is_empty()))
            .collect()
    };
    req.credentials = credentials(secrets, &services)?;
    req.rec.credential_hosts = credential_hosts(secrets, &services);
    for (i, host) in req.rec.registries.iter().enumerate() {
        req.credentials.push(builder::registry_credential(i, host));
        req.rec.credential_hosts.push(host.clone());
    }
    req.rec.credential_hosts.sort();
    req.rec.credential_hosts.dedup();
    req.rec.credential_env = req.credentials.iter().map(|c| c.env_var.clone()).collect();
    req.rec.credential_env.sort();
    req.rec.credential_env.dedup();
    req.rec.secrets = services;
    Ok(())
}

/// smolvm's `--credential` can't limit a placeholder to some headers: say which custom secrets go
/// without their header limit on a `network.egress=smolvm` sandbox.
fn header_note(credentials: &[Credential]) -> Option<String> {
    let vars: Vec<&str> = (credentials.iter())
        .filter(|c| !c.headers.is_empty())
        .map(|c| c.env_var.as_str())
        .collect();
    (!vars.is_empty()).then(|| {
        format!(
            "{}: header limits aren't enforced with network.egress=smolvm; the secret is swapped in any header",
            vars.join(", ")
        )
    })
}

/// Adds the `--static-mcp` attachment: its hosts' allow rules, its credentials and its
/// first-start steps. Returns the ids of the rules it added.
fn attach_mcp(
    req: &mut CreateRequest,
    policy: &mut Policy,
    mcp: crate::mcp::Attachment,
    first_start: &mut Option<sandbox::KitFirstStart>,
) -> Result<Vec<String>> {
    let mut added = Vec::new();
    // A rule that was already there isn't this create's: a failed create leaves it.
    for host in &mcp.hosts {
        let (id, new) = policy.insert_rule(
            Some(&req.name),
            crate::policy::Decision::Allow,
            host,
            crate::policy::MCP_VIA,
            None,
            None,
            None,
        )?;
        if new {
            added.push(id);
        }
    }
    for c in &mcp.credentials {
        req.rec.credential_hosts.extend(c.hosts.iter().cloned());
        req.rec.credential_env.push(c.env_var.clone());
    }
    req.rec.credential_hosts.sort();
    req.rec.credential_hosts.dedup();
    req.rec.credential_env.sort();
    req.rec.credential_env.dedup();
    req.credentials.extend(mcp.credentials);
    req.rec.mcp_secrets = mcp.secrets;
    req.mcp_servers = Some(mcp.names);
    if !mcp.steps.is_empty() {
        // After the kits' install hooks. A sandbox without kits gets a first start for these
        // steps alone.
        first_start
            .get_or_insert_default()
            .steps
            .install
            .extend(mcp.steps);
    }
    Ok(added)
}

/// Whether `req` gets hosted egress. Refuses kits' request rules that a fallback to smolvm egress
/// would leave unenforced.
fn egress_choice<R: Runner>(
    ctx: &Ctx<R>,
    req: &CreateRequest,
    kits: Option<&Plan>,
) -> Result<bool> {
    // A sandbox that can't be hosted falls back to smolvm egress, with the first reason why.
    let setting = crate::egress::hosted(&ctx.settings, &req.name)?;
    let smolvm_because = if !setting {
        None
    } else if !req.rec.credential_install.is_empty() {
        // Hosted egress swaps values in bento, where an install-only credential (restarted
        // away after the install hooks) has no way to be withdrawn yet.
        Some("install-only credentials need network.egress=smolvm")
    } else if ctx.services.plan(&req.name).is_none() {
        // Without its unit nothing would own the interceptor port, so every connection fails.
        Some("no service manager for its egress unit")
    } else {
        None
    };
    let hosted = setting && smolvm_because.is_none();
    tracing::info!(hosted, fallback = smolvm_because, "egress");
    // Kits are resolved for hosted egress when it may be used (`may_host`); a fallback found
    // since leaves their request rules unenforced, so refuse them before anything is made.
    if !hosted && let Some(kit) = kits.and_then(Plan::request_rules_kit) {
        bail!(
            "kit {kit}: network-policy@2 method/path rules need hosted egress, but {} uses smolvm \
             egress: {}",
            req.name,
            smolvm_because.unwrap_or("network.egress is smolvm")
        );
    }
    if let Some(why) = smolvm_because {
        crate::warning!("{why}; creating {} with smolvm egress", req.name);
    }
    Ok(hosted)
}

/// The skills label for `req`, after checking the kits' bundled skills can be linked, and the
/// install step that links them, if there are any.
fn plan_skills<R: Runner>(
    ctx: &Ctx<R>,
    req: &CreateRequest,
    kits: Option<&Plan>,
) -> Result<(
    crate::skills::Label,
    Option<crate::kits::apply::InstallStep>,
)> {
    let wants = skill_wants(kits);
    let mut bundled: Vec<&crate::kits::resolve::Bundled> =
        kits.map_or(Vec::new(), |p| p.merged.bundled.iter().collect());
    if wants.is_empty() {
        if let Some(b) = bundled.iter().find(|b| !b.optional) {
            bail!(
                "kit {}: skill {} needs a skills directory: no agent-skills@1 in this sandbox",
                b.kit,
                b.name
            );
        }
        for b in &bundled {
            eprintln!(
                "note: kit {}: skipping skill {}: no skills directory in this sandbox",
                b.kit, b.name
            );
        }
        bundled.clear();
    }
    let label = crate::skills::plan(req.skills_mode, &wants, !bundled.is_empty());
    if let Some(note) = skills_note(req, &wants) {
        eprintln!("{note}");
    }
    // A stored skill takes its name in every linking directory before bundled skills are linked
    // (agent-skill@1/host-conflict), so a required one's clash is known now: refuse it before
    // anything is made. Image content can clash too, which only the first start sees.
    if let Some(d) = label
        .dirs
        .iter()
        .find(|d| d.access == crate::skills::Access::Link)
    {
        let store = ctx.paths.skills_store();
        if let Some(b) = bundled
            .iter()
            .find(|b| !b.optional && store.join(&b.name).symlink_metadata().is_ok())
        {
            bail!(
                "failed to compose shared skills into the sandbox: bundled skills {} cannot be \
                 exposed in {}: another skill already uses the name",
                b.name,
                d.path
            );
        }
    }
    // As root, like the store's links; the script hands the links to the agent.
    let step = (!bundled.is_empty()).then(|| {
        let skills: Vec<(String, String, bool)> = bundled
            .iter()
            .map(|b| (b.name.clone(), b.source.clone(), b.optional))
            .collect();
        crate::kits::apply::InstallStep {
            label: "bundled agent skills".into(),
            kit: None,
            user: None,
            script: crate::skills::bundled_script(&label.dirs, &skills),
            relay_stderr: true,
        }
    });
    Ok((label, step))
}

/// For a `--skills` that nothing in the sandbox can use.
fn skills_note(req: &CreateRequest, wants: &[crate::skills::Want]) -> Option<String> {
    let unused =
        req.skills_asked && req.skills_mode != crate::skills::Mode::Off && wants.is_empty();
    unused.then(|| {
        format!(
            "note: --skills has no effect: agent {} has no skills directory",
            req.agent
        )
    })
}

/// A built-in agent's own `agent-skills@1` directories as read-write requests whatever its kit
/// says (the user's mode decides, as in sbx; a recorded difference from the spec's `off` default),
/// then every kit's.
fn skill_wants(kits: Option<&Plan>) -> Vec<crate::skills::Want> {
    let mut wants = Vec::new();
    if let Some(p) = kits {
        // A built-in agent's own skills directories are the agent's.
        if p.workload.is_builtin_agent() {
            wants.extend(p.workload.caps.iter().filter_map(|c| match &c.body {
                crate::kits::model::CapBody::AgentSkills { path, .. } => {
                    Some(crate::skills::Want {
                        path: path.clone(),
                        mode: crate::skills::Mode::Readwrite,
                        builtin: true,
                    })
                }
                _ => None,
            }));
        }
        wants.extend(p.merged.skill_dirs.iter().map(|d| crate::skills::Want {
            path: d.path.clone(),
            mode: d.mode,
            builtin: false,
        }));
    }
    wants
}

/// Sets `req.ssh_agent` from the kits' `ssh-agent@1` grant: refused when a required phase has no
/// host agent to back it or the socket directory isn't `private`; dropped when an optional one
/// hasn't or it isn't. Returns the notes and warnings for stderr. Internal sandboxes never get one.
fn settle_agent<R: Runner>(
    ctx: &Ctx<R>,
    req: &mut CreateRequest,
    kits: Option<&Plan>,
    private: impl FnOnce(&Path) -> bool,
) -> Result<Vec<String>> {
    req.ssh_agent = None;
    // No plan: a built-in agent's own grant.
    let built_in = crate::kits::resolve::built_in_ssh_agent();
    let grant = kits.map_or(&built_in, |p| &p.merged.ssh_agent);
    if grant.is_empty() || name::is_internal(&req.name) {
        return Ok(vec![]);
    }
    // Checked only when there's an agent.
    let dir = socket_dir(ctx, &req.name);
    let backing = match agent::host_agent(&ctx.settings, &ctx.env)? {
        Ok(_) if !private(&dir) => Err(agent::Unavailable::UnsafeDir(dir)),
        b => b,
    };
    let (label, notes) = agent::settle(&req.name, grant, &backing)?;
    req.ssh_agent = label;
    Ok(notes)
}

/// Where a new sandbox's bridge and agent sockets go: the units' directory only when host services
/// are usable and the socket paths fit the OS limit (matching `HostServices::plan()`).
fn socket_dir<R: Runner>(ctx: &Ctx<R>, name: &str) -> PathBuf {
    if ctx.services.fits(name) {
        ctx.services.sock_dir().to_path_buf()
    } else {
        bridge::socket_dir()
    }
}

/// Records the kits' `open-url@1` grant, refused when a kit requires it and this host can't open
/// URLs. An optional one is kept: the bridge checks the settings on every request.
fn settle_open_url<R: Runner>(
    ctx: &Ctx<R>,
    req: &mut CreateRequest,
    kits: Option<&Plan>,
    private: impl FnOnce(&Path) -> bool,
) -> Result<()> {
    let Some(merged) = kits.map(|p| &p.merged) else {
        return Ok(());
    };
    req.rec.open_url = merged.open_url;
    let Some(kit) = &merged.open_url_required else {
        return Ok(());
    };
    let why = if !ctx.settings.bool("browser.enabled")? {
        "browser.enabled is false"
    } else if !bridge::has_display(&ctx.env, cfg!(target_os = "linux")) {
        "there's no display over SSH"
    } else if !private(&socket_dir(ctx, &req.name)) {
        "its socket directory isn't a private directory owned by you"
    } else {
        return Ok(());
    };
    bail!("kit {kit}: com.docker.sandbox/open-url@1 needs your browser, but {why}");
}

/// What a create says when the sandbox gets host access: the localhost rule opens every host port.
fn host_access_note(name: &str, host_access: bool) -> Option<String> {
    host_access.then(|| {
        format!("note: {name} is created with host access (every port on your host's localhost)")
    })
}

/// The host's git `user.name` and `user.email`, for a kit's `git-identity@1`.
pub(crate) fn host_git_identity<R: Runner>(ctx: &Ctx<R>) -> Option<(String, String)> {
    let get = |key: &str| -> Option<String> {
        let v = crate::workspace::clone::config_get(&ctx.cwd, key).ok()??;
        let v = v.trim();
        (!v.is_empty()).then(|| v.to_string())
    };
    Some((get("user.name")?, get("user.email")?))
}

/// Prepares, creates and starts a new sandbox, applying `kits` when given. When that fails and
/// smolvm doesn't have the machine (a failed kit first start removes it), the `--deny-network`
/// rules, the kits' rules and the `--clone` remote this create added are dropped again; rules the
/// sandbox name already had stay.
pub fn create<R: Runner>(
    ctx: &Ctx<R>,
    req: &mut CreateRequest,
    deny_network: &[String],
    kits: Option<&Plan>,
) -> Result<Sandbox> {
    // Before prepare_create, which may prompt and adds the --deny-network and kit rules.
    check_free(ctx, &req.name)?;
    create_with(ctx, req, deny_network, kits, None, &mut |_| {})
}

/// Refuses host ports another program answers on: on macOS smolvm would take them over (see
/// `util::port_in_use`). UDP ones can't be asked.
pub(crate) fn check_ports_free<R: Runner>(
    ctx: &Ctx<R>,
    ports: impl IntoIterator<Item = PortMap>,
) -> Result<()> {
    let taken = |p: &PortMap| !p.udp && (ctx.port_in_use)(p.host);
    match ports.into_iter().find(taken) {
        Some(p) => bail!(
            "host port {} is already in use; choose another one, or give only {} to get a free one",
            p.host,
            p.guest
        ),
        None => Ok(()),
    }
}

/// Fails when a sandbox named `name` exists, or one that differs only in case: their files and
/// units are named after them, and macOS file systems ignore case.
pub fn check_free<R: Runner>(ctx: &Ctx<R>, name: &str) -> Result<()> {
    let all = sandbox::list(&ctx.vm)?;
    match all.iter().find(|sb| name::same(sb.name(), name)) {
        Some(sb) if sb.name() == name => {
            sb.check_finished()?;
            bail!("sandbox '{name}' already exists")
        }
        Some(sb) => bail!(
            "sandbox name '{name}' differs only in case from the existing sandbox '{}'; pass \
             --name to choose a different name",
            sb.name()
        ),
        None => Ok(()),
    }
}

/// `create` once the name is known to be free, or with `prepared` steps whose rules are already
/// in the policy (tests); `on` hears what the start and the kit steps are doing.
#[tracing::instrument(name = "provision", skip_all, fields(sandbox = %req.name))]
pub fn create_with<R: Runner>(
    ctx: &Ctx<R>,
    req: &mut CreateRequest,
    deny_network: &[String],
    kits: Option<&Plan>,
    prepared: Option<sandbox::KitFirstStart>,
    on: &mut dyn FnMut(sandbox::Event),
) -> Result<Sandbox> {
    sweep_orphans(ctx);
    // The repos a `--clone` copies, at their tops: the primary first (its `n` is 0).
    let repos: Vec<PathBuf> = req.clones().iter().map(|(c, _)| c.top.clone()).collect();
    for (n, repo) in repos.iter().enumerate() {
        clone::check_remote_free(repo, &req.name)?;
        for remote in clone::userinfo_remotes(repo).unwrap_or_default() {
            crate::warning!(
                "remote '{remote}' has a user name or token in its URL; the sandbox can \
                 read it in {}/config",
                clone::source_mount(n)
            );
        }
    }
    // The name has no machine, so kit rules under it are an interrupted create's:
    // `rm` can't reach them, so they go before this create adds its own.
    if prepared.is_none() {
        drop_stale_kit_rules(ctx, &req.name, &[])?;
    }
    let mut added: Vec<String> = prepared
        .as_ref()
        .map(|k| k.rule_ids.clone())
        .unwrap_or_default();
    // Only a remote this create made: one left by an earlier sandbox of this name (`run --rm`)
    // keeps its fetched branches.
    let mut added_remotes: Vec<&PathBuf> = Vec::new();
    let result = (|| {
        let (ids, kit) = prepare_create(ctx, req, deny_network, kits)?;
        added.extend(ids);
        let mut kit = kit.or(prepared);
        // Units serve the sockets when the host has a service manager, for the bridge and a
        // runtime agent grant (known now that the agent was settled).
        req.host_services = plan_services(ctx, req);
        if let Some(k) = &mut kit {
            k.agent_socket = req.host_services.as_ref().map(|s| s.agent.clone());
        }
        for (n, repo) in repos.iter().enumerate() {
            if clone::add_remote(repo, &req.name, n)? {
                added_remotes.push(repo);
            }
        }
        let meta = sandbox::create::meta(req);
        let plan = match kit {
            Some(kit) => {
                let plan = first_start_plan(ctx, &meta)?;
                StartPlan {
                    kit: Some(kit),
                    new_volumes: req.new_volumes.clone(),
                    ..plan
                }
            }
            None => start_plan(ctx, &meta)?,
        };
        let req: &CreateRequest = req;
        // The units go in once the machine exists (the orphan sweep would remove them before)
        // and before its first start, so a boot-time workload reaches the agent and the bridge.
        // An install-phase agent grant is served by the install hooks alone on the same socket,
        // so those units wait until they are done; the egress unit never waits, as every flow
        // of the install hooks goes through it.
        let install_grant = meta.ssh_agent.as_ref().is_some_and(|a| a.install.is_some());
        let mut on_event = |e: sandbox::Event| {
            let kinds = match e {
                sandbox::Event::Created if install_grant => {
                    meta.egress.is_some().then(|| vec![Kind::Egress])
                }
                sandbox::Event::Created => Some(service_kinds(&meta)),
                sandbox::Event::Booted if install_grant => Some(service_kinds(&meta)),
                _ => None,
            };
            if let Some(kinds) = kinds.filter(|_| req.host_services.is_some()) {
                sync_services(ctx, &req.name, &kinds, &meta);
            }
            on(e);
        };
        // So a `prune` leaves it alone. Not waited for: a create of a name in use fails.
        let _lock = crate::config::try_lock(&start_lock(ctx, &req.name))?;
        sandbox::create(
            &ctx.vm,
            req,
            &plan,
            |ids| drop_install_rules(ctx, req, ids),
            &mut on_event,
        )
    })();
    volume::settle(&req.new_volumes, result.is_ok())?;
    if result.is_err() && req.host_services.is_some() {
        // A failed first start removes the machine, and the units that were installed with it.
        let gone = matches!(sandbox::find(&ctx.vm, &req.name), Ok(None));
        if gone && let Err(e) = ctx.services.remove(&req.name) {
            crate::warning!("removing the host services of {}: {e:#}", req.name);
        }
        if gone && let Err(e) = crate::egress::forget(&ctx.paths, &req.name) {
            crate::warning!("forgetting the egress state of {}: {e:#}", req.name);
        }
    }
    let rollback = result.is_err() && (!added.is_empty() || !added_remotes.is_empty());
    let gone = rollback
        && match sandbox::find(&ctx.vm, &req.name) {
            Ok(found) => found.is_none(),
            Err(e) => {
                // Unknown whether the sandbox is gone: keep what it added (`rm` drops it).
                let name = &req.name;
                crate::warning!(
                    "couldn't check whether {name} still exists ({e:#}); what this create \
                     added was kept, and `bento rm {name}` removes it if the sandbox exists"
                );
                if !added.is_empty() {
                    crate::warning!(
                        "if it doesn't, remove its rules with `bento policy rm network \
                         --sandbox {name} --id <id>` (rule ids: {})",
                        added.join(", ")
                    );
                }
                false
            }
        };
    if gone {
        // Best effort: the create error is what matters.
        if !added.is_empty() {
            let _ = Policy::update(&ctx.paths, |policy| {
                for id in &added {
                    policy.remove_rules(Some(&req.name), Some(id), None, None, None, None);
                }
                Ok(())
            });
        }
        for repo in added_remotes {
            let _ = clone::remove_remote(repo, &req.name);
        }
    }
    if let Ok(sb) = &result {
        print_egress_warnings(ctx, sb);
    }
    result
}

/// Removes the kit rules of `name` that an interrupted create or `kit add` left in the policy:
/// install-phase ones, and those allowing hosts for a kit that isn't in `kits`, its recorded ones.
/// A recorded kit's pending rules apply from here.
fn drop_stale_kit_rules<R: Runner>(ctx: &Ctx<R>, name: &str, kits: &[KitRecord]) -> Result<()> {
    let unrecorded = |r: &Rule| {
        r.decision == Decision::Allow
            && (r.runtime_kit()).is_some_and(|kit| !kits.iter().any(|k| k.name == kit))
    };
    Policy::update(&ctx.paths, |policy| {
        let stale: Vec<String> = policy
            .stored_rules(Some(name))
            .filter(|(r, s)| s.is_some() && (r.is_kit_install() || unrecorded(r)))
            .map(|(r, _)| r.id.clone())
            .collect();
        policy.remove_rules_by_ids(name, &stale);
        let ids: Vec<String> = (policy.stored_rules(Some(name)))
            .filter(|(r, _)| r.is_pending())
            .map(|(r, _)| r.id.clone())
            .collect();
        policy.end_install(name, &ids);
        Ok(())
    })
}

/// Ends a new sandbox's install phase in the policy (`Policy::end_install`) and returns its
/// network from then on. Only this sandbox's rules change, so only its network needs pushing.
fn drop_install_rules<R: Runner>(
    ctx: &Ctx<R>,
    req: &CreateRequest,
    ids: &[String],
) -> Result<NetworkSpec> {
    let policy = Policy::update(&ctx.paths, |policy| {
        policy.end_install(&req.name, ids);
        Ok(policy.clone())
    })?;
    Ok(compile::network(
        &policy,
        &req.name,
        &req.rec.credential_hosts,
        req.rec.host_access,
        req.egress.is_some(),
    ))
}

/// Pushes the policy (as just saved) to running sandboxes. Failures are warnings: the policy
/// applies on each sandbox's next start anyway.
pub fn push_network<R: Runner>(ctx: &Ctx<R>, policy: &Policy) -> Result<()> {
    push_network_with(ctx, policy, &sandbox::Listing::new(&ctx.vm))
}

/// `push_network` for a caller that already listed (or will list) the sandboxes.
pub fn push_network_with<R: Runner>(
    ctx: &Ctx<R>,
    policy: &Policy,
    sandboxes: &sandbox::Listing<R>,
) -> Result<()> {
    // Before the first download there is no smolvm to ask, and no sandbox to update.
    if ctx.smolvm.managed && !ctx.smolvm.bin.is_file() {
        return Ok(());
    }
    let sandboxes = match sandboxes.get() {
        Ok(s) => s,
        Err(e) => {
            crate::warning!(
                "couldn't update running sandboxes ({e:#}); the change applies when they next start"
            );
            return Ok(());
        }
    };
    let mut updated = 0;
    for sb in (sandboxes.iter()).filter(|s| s.is_running() && s.in_setup(&ctx.paths)) {
        let network = compile::network_of(policy, &sb.meta);
        let hosted = sb.meta.egress.is_some();
        // smolvm has nothing to change; a hosted sandbox's egress process reads the policy itself.
        if sb.open && network == NetworkSpec::Open {
            if hosted {
                updated += 1;
            } else if (policy.rules_for(Some(sb.name()))).any(|(r, _)| r.decision == Decision::Deny)
            {
                crate::warning!(
                    "{}: under allow-all, smolvm egress doesn't apply new deny rules to it",
                    sb.name()
                );
            }
            continue;
        }
        match ctx.vm.update_network(&sb.machine, &network) {
            Ok(()) => updated += 1,
            Err(e) if hosted && network != NetworkSpec::Open => crate::warning!(
                "{}: its egress process applies the change now; smolvm's allow list changes on its \
                 next start ({e:#})",
                sb.name()
            ),
            Err(e) => crate::warning!(
                "{}: the change applies on its next start ({e:#})",
                sb.name()
            ),
        }
    }
    if updated > 0 {
        writeln!(&ctx.out, "Updated {updated} running sandbox(es)")?;
    }
    Ok(())
}

#[cfg(test)]
mod services_tests;

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

//! Sandboxes: smolvm machines that smolbento created, identified by their `sbx.*` labels.

mod clone_step;
pub mod create;
mod display;
mod engine;
pub mod env;
mod guest_cmd;
mod kit_steps;
pub mod labels;
pub mod name;
pub mod options;
pub mod session;
mod volumes;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};

use crate::bridge;
use crate::kits::apply::KitSteps;
use crate::smolvm::{
    ExecSpec, Machine, MachineState, NetworkSpec, PortMap, PublishedPort, PullProgress, Runner,
    Smolvm,
};
use crate::workspace::{MOUNTLESS_WORKDIR, Workspace};

pub use clone_step::*;
pub use create::CreateRequest;
pub use display::start_env as display_env;
pub use engine::start_engine;
pub use guest_cmd::*;
pub use kit_steps::*;
pub use labels::{Engine, Meta, Recorded};

/// What a create or start is doing, for the caller's progress output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event<'a> {
    /// The machine exists and hasn't started: the host's units for its sockets can be installed.
    Created,
    /// The first start, with its kit install hooks, is done; the startup hooks follow.
    Booted,
    /// `machine start` begins; smolvm pulls the image first when it's missing.
    Boot,
    /// smolvm's image pull progress.
    Pull(PullProgress),
    /// The machine is up; the guest setup begins.
    Setup,
    /// A kit's part of the first start begins: its install hooks, and for the last kit the
    /// rest of the first start.
    Install(&'a str),
}

/// What a start needs beyond the machine: its network, the secret values for its credentials
/// (only ever passed as env to `machine start`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartPlan {
    pub network: NetworkSpec,
    pub env: Vec<(String, String)>,
    /// Credential env vars without a value, removed from the inherited environment so the host
    /// shell's same-named variables can't stand in for them.
    pub remove: Vec<String>,
    /// Hosted egress: where bento's interceptor listens; `env` then holds only its token.
    pub egress: Option<std::net::SocketAddr>,
    /// One per cloned repo, the primary first; each clone is skipped once it exists, its remote
    /// copy is not.
    pub clones: Vec<CloneStep>,
    /// The host port this start serves the sandbox's display on (`display@1`); `env` has it too.
    pub display_port: Option<u16>,
    /// Start with `--branchable` so `bento fork` can copy it; only for forkable sandboxes.
    pub branchable: bool,
    /// Volumes this start mounts for the first time; only `create` has any.
    pub new_volumes: Vec<crate::kits::volume::NewVolume>,
    /// smolvm's own guest files (`agent-rootfs`), whose tools grow a new volume.
    pub guest_tools: PathBuf,
    /// Kit steps for the first start; only `create` runs them.
    pub kit: Option<KitFirstStart>,
}

/// A kit sandbox's first start, after the usual setup (spec "Data flow" 7).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KitFirstStart {
    pub steps: KitSteps,
    /// Install-only credential env vars (`sbx.credential-install`): set for the install hooks,
    /// then the machine restarts without them.
    pub restart_without: Vec<String>,
    /// Every policy rule id the kits added, removed again by `provision::create` when the create
    /// fails.
    pub rule_ids: Vec<String>,
    /// Where an install-phase `ssh-agent@1` grant (`sbx.ssh-agent`) finds the host agent while
    /// the install hooks run.
    pub agent_backing: Option<crate::ssh_agent::filter::Backing>,
    /// The agent socket the install hooks' grant is served at; `None`: `bridge::agent_socket`.
    pub agent_socket: Option<std::path::PathBuf>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Sandbox {
    pub meta: Meta,
    pub machine: String,
    pub state: MachineState,
    /// Filled from `machine status` for running sandboxes.
    pub ports: Vec<PublishedPort>,
    /// The machine's image, when smolvm reports one.
    pub image: Option<String>,
    /// The machine has no allow list, which smolvm can't change while it runs.
    pub open: bool,
}

impl Sandbox {
    pub fn from_machine(m: &Machine) -> Option<Sandbox> {
        let mut meta = Meta::from_labels(&m.labels)?;
        meta.rec.no_credential_bindings = m.credentials.is_empty();
        Some(Sandbox {
            meta,
            machine: m.name.clone(),
            state: m.state,
            ports: m.published_ports.clone(),
            image: m.image.clone(),
            open: m.allowed_hosts.is_none() && m.allowed_cidrs.is_none(),
        })
    }

    pub fn name(&self) -> &str {
        &self.meta.name
    }

    pub fn is_running(&self) -> bool {
        self.state == MachineState::Running
    }

    /// Whether this setup's policy applies to it (`labels::SETUP`).
    pub fn in_setup(&self, paths: &crate::config::Paths) -> bool {
        self.meta.setup.as_deref() == Some(crate::host_service::namespace(paths).as_str())
    }

    /// Refuses a sandbox whose create hasn't finished.
    pub fn check_finished(&self) -> Result<()> {
        if self.meta.unfinished {
            let name = self.name();
            anyhow::bail!(
                "sandbox '{name}' isn't ready: another command is still creating it, or its \
                 create was interrupted\n  \
                 try: wait for that command; if there is none, bento rm {name} and create it again"
            );
        }
        Ok(())
    }

    /// The primary workspace, else the workload image's WORKDIR, else sbx's mountless directory.
    pub fn workdir(&self) -> String {
        (self.meta.workspace())
            .or(self.meta.rec.image_workdir.as_deref())
            .unwrap_or(MOUNTLESS_WORKDIR)
            .into()
    }
}

pub fn find<R: Runner>(vm: &Smolvm<R>, name: &str) -> Result<Option<Sandbox>> {
    Ok(vm
        .status(&name::machine_name(name))?
        .as_ref()
        .and_then(Sandbox::from_machine))
}

pub fn get<R: Runner>(vm: &Smolvm<R>, name: &str) -> Result<Sandbox> {
    find(vm, name)?.ok_or_else(|| not_found(name))
}

/// `name` among already listed sandboxes (from `list`), with `get`'s error.
pub fn pick<'a>(all: &'a [Sandbox], name: &str) -> Result<&'a Sandbox> {
    all.iter()
        .find(|sb| sb.name() == name)
        .ok_or_else(|| not_found(name))
}

/// sbx's wording for a sandbox that doesn't exist.
pub fn not_found(name: &str) -> anyhow::Error {
    anyhow::anyhow!("sandbox '{name}' not found\n  try: bento ls")
}

/// `list`, run on first use and kept: a command that needs the list several times asks smolvm
/// once. Only for steps with nothing in between that changes the sandboxes.
pub struct Listing<'a, R: Runner> {
    vm: &'a Smolvm<R>,
    cell: std::cell::OnceCell<Result<Vec<Sandbox>>>,
}

impl<'a, R: Runner> Listing<'a, R> {
    pub fn new(vm: &'a Smolvm<R>) -> Self {
        Self {
            vm,
            cell: std::cell::OnceCell::new(),
        }
    }

    pub fn get(&self) -> Result<&[Sandbox], &anyhow::Error> {
        self.cell.get_or_init(|| list(self.vm)).as_deref()
    }
}

/// All sandboxes, sorted by name, from one smolvm call: without their published ports, which
/// only `machine status` reports (`get`).
pub fn list<R: Runner>(vm: &Smolvm<R>) -> Result<Vec<Sandbox>> {
    let mut out: Vec<Sandbox> = vm
        .list()?
        .iter()
        .filter_map(Sandbox::from_machine)
        .collect();
    out.sort_by(|a, b| a.meta.name.cmp(&b.meta.name));
    Ok(out)
}

/// Applies the network to the stopped machine, starts it with the secret env, then its setup steps.
/// A failed setup step stops the machine again: left running half set up, later commands would
/// skip `start` and never retry it. `on` hears what it's doing.
pub fn start<R: Runner>(
    vm: &Smolvm<R>,
    sb: &Sandbox,
    plan: &StartPlan,
    on: &mut dyn FnMut(Event),
) -> Result<()> {
    start_checked(vm, sb, plan, on, &bridge::ensure_private_dir).map_err(|e| hint_full_disk(sb, e))
}

/// `start`, with `private` deciding whether the bridge's socket directory is safe.
#[tracing::instrument(name = "start", skip_all, fields(sandbox = %sb.name()))]
fn start_checked<R: Runner>(
    vm: &Smolvm<R>,
    sb: &Sandbox,
    plan: &StartPlan,
    on: &mut dyn FnMut(Event),
    private: &dyn Fn(&Path) -> bool,
) -> Result<()> {
    vm.update_network(&sb.machine, &plan.network)
        .context("applying the network policy")?;
    on(Event::Boot);
    vm.start(
        &sb.machine,
        plan.branchable,
        &plan.env,
        &plan.remove,
        plan.egress,
        &mut |p| on(Event::Pull(p)),
    )
    .map_err(|e| name_missing_folder(sb, e))?;
    on(Event::Setup);
    if let Err(e) = setup(vm, sb, plan, private) {
        if let Err(stop) = vm.stop(&sb.machine) {
            crate::warning!("stopping {} after the failed start: {stop:#}", sb.name());
        }
        return Err(e);
    }
    Ok(())
}

/// smolvm's error for a mounted host folder that is gone doesn't name it.
fn name_missing_folder(sb: &Sandbox, e: anyhow::Error) -> anyhow::Error {
    let workspaces = (sb.meta.workspaces.iter()).map(|w| Workspace::from_label(w).path);
    let mounts = sb.meta.host_mounts.values().map(PathBuf::from);
    let disks = sb.meta.volume_disks().map(PathBuf::from);
    match (workspaces.chain(mounts).chain(disks)).find(|p| !p.exists()) {
        Some(p) => e.context(format!(
            "{} is gone, and {} needs it to start; put it back, or remove the sandbox",
            p.display(),
            sb.name()
        )),
        None => e,
    }
}

/// A sandbox with a full disk can't start, so nothing can be deleted in it: says how to grow the
/// disk. Not during a create, which removes the sandbox. smolvm has no error code for it.
fn hint_full_disk(sb: &Sandbox, e: anyhow::Error) -> anyhow::Error {
    if sb.meta.unfinished || !format!("{e:#}").contains("No space left on device") {
        return e;
    }
    anyhow!(
        "{e:#}\n{}'s disk is probably full; its files are still there\n  \
         try: bento smolvm machine update -n {} --storage 30 (GiB; more than it has, 20 by \
         default), then start it again and delete what you don't need",
        sb.name(),
        sb.machine
    )
}

/// What follows `machine start`: the guest's hosts file, the clone, then the kits' startup
/// hooks (a no-op without kits; deferred during a kit first start). A failed blocking startup
/// hook only warns; a `dockerd@1` engine that doesn't answer fails the start.
#[tracing::instrument(name = "setup", skip_all)]
fn setup<R: Runner>(
    vm: &Smolvm<R>,
    sb: &Sandbox,
    plan: &StartPlan,
    private: &dyn Fn(&Path) -> bool,
) -> Result<()> {
    // Where `bento display` finds this start's screen.
    if let Some(port) = plan.display_port {
        vm.set_label(&sb.machine, labels::DISPLAY_PORT, &port.to_string())?;
    }
    // First, so nothing in the sandbox runs without them. Fatal, as in sbx.
    mount_volumes(vm, sb, plan)?;
    for m in &sb.meta.added_mounts {
        let m = Workspace::from_label(m);
        vm.mount_add(&sb.machine, &m.mount()).with_context(|| {
            format!(
                "mounting {0}, which bento mount added\n  try: put the folder back, or bento \
                 umount {1} {0}",
                m.label().trim_end_matches(":ro"),
                sb.name()
            )
        })?;
    }
    // Not fatal: an image without a writable /etc/hosts still works, just without the name.
    if let Err(e) = vm.exec_captured(&ExecSpec::sh(&sb.machine, "root", start_cmd())) {
        crate::warning!(
            "{}: couldn't add host.docker.internal to /etc/hosts: {e:#}",
            sb.name()
        );
    }
    // Fatal: the files can hold commands that run on the host, so the agent mustn't edit them.
    if let Some(cmd) = lockdown_cmd(sb.meta.rec.no_fuse, &sb.meta.rec.read_only_files) {
        vm.exec_captured(&ExecSpec::sh(&sb.machine, "root", cmd))
            .context(
                "couldn't protect the environment files from the agent (`writableEnvFiles: true` \
                 leaves them writable)",
            )?;
    }
    // Not fatal either: without the shims the agent prints URLs instead of opening them. Without
    // the bridge, any shims a fork's disk came with are removed (they'd reach its parent).
    // The socket directory is checked on every start: /tmp can be emptied (macOS does on reboot)
    // and another user can create it first, then the mount would reach them. The SSH agent's
    // socket is in the same directory; a start only warns for it, as sessions serve it and
    // `listener::bind` checks the directory again then.
    let dir = bridge::socket_dir();
    // Units own the sockets of a `service` sandbox, in a directory `host_service` keeps private.
    let safe = !(sb.meta.bridge || sb.meta.ssh_agent.is_some()) || sb.meta.service || private(&dir);
    if !safe {
        for w in unsafe_dir_warnings(sb, &dir) {
            eprintln!("{w}");
        }
    }
    let (shims, what) = if sb.meta.bridge && safe {
        (bridge::install_cmd(), "install")
    } else {
        (bridge::remove_cmd(), "remove")
    };
    if let Err(e) = vm.exec_captured(&ExecSpec::sh(&sb.machine, "root", shims)) {
        crate::warning!(
            "{}: couldn't {what} the browser and clipboard shims: {e:#}",
            sb.name()
        );
    }
    // Not fatal: without links and binds the agent doesn't see the shared skills this start.
    // As root, as in sbx; the script hands the directories and links to the agent's uid.
    if let Some(script) = sb
        .meta
        .skills
        .as_ref()
        .and_then(|l| crate::skills::link_script(&l.dirs))
        && let Err(e) = vm.exec_captured(&ExecSpec::sh(&sb.machine, "root", script))
    {
        crate::warning!("{}: couldn't set up shared skills: {e:#}", sb.name());
    }
    for step in &plan.clones {
        for w in run_clone(vm, sb, step)? {
            eprintln!("{w}");
        }
    }
    // A kit first start runs them once its startup scripts are written. The engine answers
    // first (`dockerd@1`), and unlike a hook it fails the start.
    if plan.kit.is_none() {
        close_install_agent_socket(vm, sb);
        display::start_granted(vm, sb)?;
        engine::start_granted(vm, sb)?;
        if let Err(e) = run_startup(vm, sb, None) {
            eprintln!("{}", startup_failure_warning(vm, sb, &e));
        }
    }
    Ok(())
}

fn mount_volumes<R: Runner>(vm: &Smolvm<R>, sb: &Sandbox, plan: &StartPlan) -> Result<()> {
    if sb.meta.volumes.is_empty() {
        return Ok(());
    }
    let tools = volumes::needs_tools(&plan.new_volumes);
    if tools {
        vm.mount_add(
            &sb.machine,
            &crate::smolvm::Mount {
                host: Some(plan.guest_tools.clone()),
                guest: volumes::TOOLS.into(),
                read_only: true,
            },
        )
        .context("mounting smolvm's guest tools, to grow a new volume")?;
    }
    let script = volumes::mount_script(&sb.meta.volumes, &plan.new_volumes);
    vm.exec_captured(&ExecSpec::sh(&sb.machine, "root", script))
        .context("mounting the kits' volumes")?;
    if tools {
        vm.mount_remove(&sb.machine, volumes::TOOLS)?;
    }
    Ok(())
}

/// What a start says when the socket directory isn't private: per socket the sandbox has.
fn unsafe_dir_warnings(sb: &Sandbox, dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut warn = |what: &str| {
        out.push(format!(
            "warning: {} isn't a private directory owned by you; {} gets no {what} unless \
             it can be made private",
            dir.display(),
            sb.name()
        ))
    };
    if sb.meta.bridge {
        warn("browser or clipboard bridge");
    }
    if sb.meta.ssh_agent.is_some() {
        warn("SSH agent");
    }
    out
}

/// New host ports for a stopped sandbox's picked ones (`sbx.auto-ports`), as sbx picks them at
/// each start: one picked before may have been taken since.
pub fn repick_ports<R: Runner>(vm: &Smolvm<R>, sb: &Sandbox) -> Result<()> {
    let no_host = || -> Result<u16> { anyhow::bail!("no host port") };
    let old: Vec<PortMap> = (sb.meta.rec.auto_ports.iter())
        .filter_map(|p| options::parse_publish(p, &no_host).ok())
        .collect();
    if old.is_empty() {
        return Ok(());
    }
    let new: Vec<PortMap> = (old.iter().zip(options::free_ports(old.len())?))
        .map(|(p, host)| PortMap { host, ..*p })
        .collect();
    let label = new.iter().map(PortMap::arg).collect::<Vec<_>>().join(",");
    vm.update(&sb.machine, &old, &new, &[(labels::AUTO_PORTS, label)])
}

/// Starts the sandbox if needed. The plan is only computed for a start, because resolving secrets
/// can ask for Touch ID.
pub fn ensure_running<R: Runner>(
    vm: &Smolvm<R>,
    sb: &mut Sandbox,
    plan: impl FnOnce() -> Result<StartPlan>,
) -> Result<()> {
    if !sb.is_running() {
        start(vm, sb, &plan()?, &mut |_| {})?;
        sb.state = MachineState::Running;
    }
    Ok(())
}

/// Creates and starts a new sandbox (the caller checked the name is free), then runs its kit
/// steps. `drop_install_rules` removes the install-phase rules from the policy and returns this
/// sandbox's network without them. A failed first start (the start itself, its setup, or a kit
/// step) removes the sandbox.
/// `on` hears what the start and the kit steps are doing.
#[tracing::instrument(name = "create", skip_all)]
pub fn create<R: Runner>(
    vm: &Smolvm<R>,
    req: &CreateRequest,
    plan: &StartPlan,
    drop_install_rules: impl FnOnce(&[String]) -> Result<NetworkSpec>,
    on: &mut dyn FnMut(Event),
) -> Result<Sandbox> {
    let mut checked = req.clone();
    if let Some(warning) = create::drop_unsafe_bridge(&mut checked, bridge::ensure_private_dir) {
        eprintln!("{warning}");
    }
    let spec = create::spec(&checked);
    create::check_guest_paths(&spec)?;
    create::check_volumes(&spec, &req.kit_volumes)?;
    vm.create(&spec)
        .map_err(|e| already_created(vm, &req.name, e))?;
    let mut sb = get(vm, &req.name)?;
    on(Event::Created);
    // A sandbox whose first start failed isn't usable, so it is removed (as sbx does) and the
    // same command can simply be run again. The cause, which names the step that failed, stays
    // in the chain, where a smolvm error's hint is looked up.
    let removed = |e: anyhow::Error| match vm.delete(&sb.machine) {
        Ok(()) => e.context("the first start failed (the sandbox was removed)"),
        Err(d) => anyhow!(
            "the first start failed: {e:#}\nremoving the sandbox failed too ({d:#}); remove it \
             with `bento rm -f {}`",
            sb.name()
        ),
    };
    let Some(kit) = &plan.kit else {
        start(vm, &sb, plan, on)
            .and_then(|()| mark_finished(vm, &sb))
            .map_err(removed)?;
        on(Event::Booted);
        sb.state = MachineState::Running;
        sb.meta.unfinished = false;
        return Ok(sb);
    };
    start(vm, &sb, plan, on)
        .and_then(|()| first_start(vm, &sb, plan, kit, drop_install_rules, on))
        .and_then(|()| display::start_granted(vm, &sb))
        .and_then(|()| engine::start_granted(vm, &sb))
        .map_err(removed)?;
    on(Event::Booted);
    if let Err(e) = run_startup(vm, &sb, None) {
        eprintln!("{}", startup_failure_warning(vm, &sb, &e));
    }
    mark_finished(vm, &sb).map_err(removed)?;
    sb.state = MachineState::Running;
    sb.meta.unfinished = false;
    Ok(sb)
}

/// smolvm's refusal of a name that another command took after the caller found it free, told as a
/// use of that sandbox would be.
fn already_created<R: Runner>(vm: &Smolvm<R>, name: &str, e: anyhow::Error) -> anyhow::Error {
    let conflict =
        (e.downcast_ref::<crate::smolvm::SmolvmError>()).is_some_and(|e| e.code == "CONFLICT");
    match conflict.then(|| find(vm, name)) {
        Some(Ok(Some(sb))) => (sb.check_finished().err())
            .unwrap_or_else(|| anyhow!("another command just created sandbox '{name}'")),
        _ => e,
    }
}

/// The last step of a create: from here on the sandbox can be used.
fn mark_finished<R: Runner>(vm: &Smolvm<R>, sb: &Sandbox) -> Result<()> {
    if !sb.meta.unfinished {
        return Ok(());
    }
    vm.set_label(&sb.machine, labels::UNFINISHED, "false")
        .context("recording that the setup is done")
}

/// Steps 3–8 of the first start (spec "Data flow" 7); the caller removes the sandbox on error.
#[tracing::instrument(name = "first_start", skip_all)]
fn first_start<R: Runner>(
    vm: &Smolvm<R>,
    sb: &Sandbox,
    plan: &StartPlan,
    kit: &KitFirstStart,
    drop_install_rules: impl FnOnce(&[String]) -> Result<NetworkSpec>,
    on: &mut dyn FnMut(Event),
) -> Result<()> {
    // An install-phase `ssh-agent@1` grant is served while the install hooks run only.
    let agent = install_agent(sb, kit);
    let after_install = || -> Result<()> {
        drop(agent);
        let mut network = plan.network.clone();
        if !kit.steps.install_rules.is_empty() {
            network = drop_install_rules(&kit.steps.install_rules)
                .context("removing the install-phase network rules")?;
        }
        // A restart below applies `network` itself (`start` sends it to the stopped machine).
        // An open network (allow-all) has no allow list to close, and smolvm can't change one live.
        if !kit.steps.install_rules.is_empty()
            && kit.restart_without.is_empty()
            && network != NetworkSpec::Open
        {
            // R11: smolvm resolves each allowed host to CIDRs, and `--remove-allow-host` leaves
            // those behind, so the host would stay reachable by IP. `update_network` sends
            // `--reset-allow-list` with the whole list, which clears the stored hosts and CIDRs
            // and replaces the running allow list (learned IPs of names no longer allowed are
            // dropped too).
            vm.update_network(&sb.machine, &network)
                .context("removing the install-phase network rules")?;
        }
        if !kit.restart_without.is_empty() {
            vm.stop(&sb.machine)
                .context("restarting without install-only credentials")?;
            // smolvm sets a binding's placeholder at every start, value or not.
            vm.remove_credentials(&sb.machine, &kit.restart_without)
                .context("removing install-only credentials")?;
            let without = |v: &String| kit.restart_without.contains(v);
            let restart = StartPlan {
                network,
                new_volumes: Vec::new(),
                env: plan
                    .env
                    .iter()
                    .filter(|(k, _)| !without(k))
                    .cloned()
                    .collect(),
                remove: plan
                    .remove
                    .iter()
                    .chain(&kit.restart_without)
                    .cloned()
                    .collect(),
                ..plan.clone()
            };
            start(vm, sb, &restart, &mut |_| {})
                .context("restarting without install-only credentials")?;
        }
        // After the restart above, which mounts the socket again.
        close_install_agent_socket(vm, sb);
        Ok(())
    };
    apply_kit_steps(vm, sb, &kit.steps, after_install, on).map_err(|(_, e)| e)
}

/// Ends an install-only `ssh-agent@1` grant in the guest (`tck: ssh-agent@1/phase-scoped`): smolvm
/// bind-mounts the agent socket at every start, so once the install hooks are done it's unmounted
/// and removed, and a connection fails instead of reaching a host that refuses it (the host side
/// serves no runtime grant either way). Lazily: a connection may still be open. Not fatal: the
/// host still refuses.
fn close_install_agent_socket<R: Runner>(vm: &Smolvm<R>, sb: &Sandbox) {
    if !sb
        .meta
        .ssh_agent
        .as_ref()
        .is_some_and(|g| g.runtime.is_none())
    {
        return;
    }
    let s = crate::ssh_agent::GUEST_SOCKET;
    let cmd = format!("{}umount -l {s}; rm -f {s}", crate::util::MOUNT_SH);
    if let Err(e) = vm.exec_captured(&ExecSpec::sh(&sb.machine, "root", cmd)) {
        crate::warning!(
            "{}: couldn't close the install-phase SSH agent socket: {e:#}",
            sb.name()
        );
    }
}

/// Serves the sandbox's install-phase agent grant, if it has one and install hooks to run.
/// `kit.agent_backing` is `None` only in tests.
fn install_agent(sb: &Sandbox, kit: &KitFirstStart) -> Option<bridge::Server> {
    let access = sb.meta.ssh_agent.as_ref()?.install.clone()?;
    let backing = kit.agent_backing.clone()?;
    if kit.steps.install.is_empty() {
        return None;
    }
    let socket = kit
        .agent_socket
        .clone()
        .unwrap_or_else(|| bridge::agent_socket(sb.name()));
    crate::ssh_agent::filter::serve_for(sb.name(), &socket, access, backing)
}

#[cfg(test)]
mod tests;

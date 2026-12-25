//! `_serve egress SANDBOX`: the interceptor a hosted sandbox's egress unit runs.

use super::filter::{Filter, PolicySource, Restart, connection};
use super::log::{deny_line, shown};
use super::rules;
use super::{load_ca, policy, token};
use crate::cli::Ctx;
use crate::config::Paths;
use crate::sandbox;
use crate::secrets::resolve::{bound_vars, resolve, unresolved, with_value};
use crate::secrets::{SecretEntry, SecretsFile};
use crate::smolvm::{Credential, Runner};
use anyhow::{Context, Result, anyhow, bail};
use egress_front::{
    CredentialRequest, CredentialResolver, Decision, Flow, InterceptorConfig, ResolveError,
    Zeroizing, activated_listener, serve,
};
use std::collections::BTreeMap;
use std::io::Write;
use std::os::fd::AsFd;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

/// macOS's per-process cap (`OPEN_MAX`); setrlimit refuses a soft limit above it.
const FD_CAP: u64 = 10240;

/// The soft fd limit to ask for: raised to `min(hard, FD_CAP)`, never lowered.
fn wanted_soft(soft: u64, hard: u64) -> Option<u64> {
    let want = hard.min(FD_CAP);
    (want > soft).then_some(want)
}

/// Room for 256 flows at about 6 fds each (the unit's soft limit may be 256).
fn raise_fd_limit() {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is a valid rlimit for the call to fill or read.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
            eprintln!(
                "egress: reading the fd limit: {}",
                std::io::Error::last_os_error()
            );
            return;
        }
        let Some(want) = wanted_soft(lim.rlim_cur, lim.rlim_max) else {
            return;
        };
        lim.rlim_cur = want;
        if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) != 0 {
            eprintln!(
                "egress: raising the fd limit: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

/// The size past which the log is emptied: a guest causes most lines, and never has to stop.
const LOG_MAX: u64 = 10 * 1024 * 1024;

/// Empties `log`, open for appending, when it's over `LOG_MAX`.
fn cap_log(log: &std::fs::File) -> std::io::Result<()> {
    let m = log.metadata()?;
    if m.is_file() && m.len() > LOG_MAX {
        log.set_len(0)?;
        writeln!(&*log, "egress: emptied this log, it was over 10 MiB")?;
    }
    Ok(())
}

/// Keeps the unit's log, this process's stderr, near `LOG_MAX` while it runs.
fn keep_log_small() -> Result<()> {
    let log = std::fs::File::from(std::io::stderr().as_fd().try_clone_to_owned()?);
    std::thread::spawn(move || {
        while cap_log(&log).is_ok() {
            std::thread::sleep(Duration::from_secs(5));
        }
    });
    Ok(())
}

/// Serves the unit's activated listener until the process is stopped.
pub fn run<R: Runner>(ctx: &Ctx<R>, name: &str) -> Result<()> {
    raise_fd_limit();
    let Some(listener) = activated_listener()? else {
        bail!("_serve egress runs only under its unit");
    };
    keep_log_small()?;
    let sb = sandbox::get(&ctx.vm, name)?;
    let Some(label) = sb.meta.egress.as_ref() else {
        bail!("sandbox '{name}' has no sbx.egress label");
    };
    let ca = load_ca(&ctx.paths, name)?;
    let token = decode_token(&token(&ctx.paths, name)?)?;
    let secrets = SecretsFile::load(&ctx.paths)?;
    let registries = super::registries::bindings(&secrets, name, ctx.store.as_ref());
    for line in &registries.skipped {
        eprintln!("egress: {line}");
    }
    let hosts: Vec<String> = label
        .bindings
        .iter()
        .flat_map(|b| b.hosts.clone())
        .collect();
    let source = Arc::new(PolicySource::new(&ctx.paths, name));
    let ruled = source.snapshot().ruled().unwrap_or_default();
    let mut terminated = hosts.clone();
    terminated.extend(ruled.iter().cloned());
    // Decrypted, but not in `hosts`: a login doesn't open its registry, the sandbox's policy does.
    terminated.extend(registries.hosts.iter().cloned());
    terminated.sort();
    terminated.dedup();
    // The unit's socket starts the process again on the next connection.
    let restart = Restart::new(ruled.clone(), Box::new(|| std::process::exit(0)));
    let host_access = sb.meta.rec.host_access;
    let mut credentials = policy(label);
    credentials
        .credentials
        .extend(registries.policy.credentials);
    let config = InterceptorConfig {
        machine: sb.machine,
        policy: credentials,
        placeholders: label
            .bindings
            .iter()
            .map(|b| (b.name.clone(), b.placeholder.clone()))
            .collect(),
        ca,
        extra_cas: vec![],
        upstream_roots_pem: vec![],
        // Bindings already decrypt their hosts.
        terminate_hosts: ruled,
        request_filter: Some(Arc::new(Filter(source.clone()))),
    };
    let sandbox = name.to_string();
    let decide = Arc::new(move |f: &Flow| {
        // One read of the policy for the whole decision.
        let snap = source.snapshot();
        restart.check(snap.ruled().as_deref());
        let (mut decision, mut reason) =
            rules::decide(&snap.file, &sandbox, host_access, &hosts, f);
        if decision == Decision::Allow
            && let Some(step) = connection(&snap.policy, f, &terminated)
        {
            (decision, reason) = step;
        }
        // Only the name, address and port: the request itself is decided (and logged) by the filter.
        tracing::debug!(flow = %shown(&host(f)), port = f.port, ?decision, %reason, "egress flow");
        if decision == Decision::Deny {
            eprintln!("{}", deny_line(&host(f), f.port, &reason));
        }
        decision
    });
    let meta = Arc::new(sb.meta);
    let mut live = live_secrets(ctx, &secrets, &meta);
    let logins: Values = (registries.values.into_iter())
        .map(|(name, value)| (name, Zeroizing::new(value)))
        .collect();
    live.push(LiveSecret {
        bindings: logins.keys().cloned().collect(),
        after: None,
        read: Box::new(move || logins.clone()),
        held: Mutex::default(),
    });
    let live = Arc::new(Live(live));
    // Serves while the secrets are read: a slow one holds up only the requests that use it.
    let serving = live.clone();
    let server = std::thread::spawn(move || serve(listener, token, config, serving, decide));
    let bound: Vec<String> = (live.0.iter())
        .flat_map(|s| s.values().into_keys())
        .collect();
    report_unresolved(&ctx.paths, name, &unresolved(&secrets, &meta, &bound));
    server
        .join()
        .map_err(|_| anyhow!("the egress interceptor panicked"))?
        .context("egress interceptor failed to start")
}

/// Values by binding name; one without a value is absent, so its requests fail.
type Values = BTreeMap<String, Zeroizing<String>>;

/// Writes which secrets have no value, by name, for the start that started this process to tell
/// the user (`provision::egress_warnings`). Only a report: the process serves without it.
fn report_unresolved(paths: &Paths, sandbox: &str, secrets: &[String]) {
    let text: String = secrets.iter().map(|n| format!("{n}\n")).collect();
    let file = super::unresolved_file(paths, sandbox);
    if let Err(e) = crate::config::write_atomic(
        &file,
        text.as_bytes(),
        None,
        crate::config::Symlink::Replace,
    ) {
        eprintln!("egress: writing {}: {e:#}", file.display());
    }
}

/// Each of the sandbox's secrets, read separately: a slow or `on-demand` one holds up no other.
fn live_secrets<R: Runner>(
    ctx: &Ctx<R>,
    secrets: &SecretsFile,
    meta: &Arc<sandbox::Meta>,
) -> Vec<LiveSecret> {
    let services = meta.rec.secrets.iter().map(|name| {
        let entry = secrets.entry_for(&meta.name, meta.fork_of.as_deref(), name);
        let service = secrets.service(name);
        let vars = (service.iter()).flat_map(|s| bound_vars(s, meta, name, false).into_iter());
        (name, entry, vars.cloned().collect())
    });
    let mcp = (meta.rec.mcp_secrets.iter())
        .map(|(var, name)| (name, secrets.global_entry(name), vec![var.clone()]));
    let live = |(name, entry, vars): (&String, Option<&SecretEntry>, Vec<String>)| {
        let Some(entry) = entry.cloned() else {
            eprintln!("egress: the {name} secret is no longer set; requests using it will fail");
            return None;
        };
        // Such as one only the install steps get.
        if vars.is_empty() {
            return None;
        }
        let (meta, paths, env) = (meta.clone(), ctx.paths.clone(), ctx.env.clone());
        Some(LiveSecret {
            bindings: vars.iter().map(|v| Credential::binding(v)).collect(),
            after: entry.refresh_after(),
            read: Box::new(move || {
                let store = crate::secrets::store::platform(&paths, &env);
                match resolve(&entry, store.as_ref()) {
                    Ok(value) => (with_value(&meta, vars.iter().collect(), &value).into_iter())
                        .map(|(var, value)| (Credential::binding(&var), Zeroizing::new(value)))
                        .collect(),
                    Err(e) => {
                        eprintln!("egress: {} secret: {e:#}", entry.service);
                        Values::new()
                    }
                }
            }),
            held: Mutex::default(),
        })
    };
    services.chain(mcp).filter_map(live).collect()
}

/// How soon a secret that couldn't be read is tried again, unless its own time is shorter.
const RETRY: Duration = Duration::from_secs(60);

/// One secret's values as last read. They're read again on use, not on a timer: a password
/// manager may ask the user each time.
struct LiveSecret {
    bindings: Vec<String>,
    /// How long a value is used; none: until this process restarts.
    after: Option<Duration>,
    read: Box<dyn Fn() -> Values + Send + Sync>,
    held: Mutex<Option<Held>>,
}

struct Held {
    values: Values,
    /// When they're read again; none: never. Wall time: a Mac's monotonic clock stops in sleep.
    until: Option<SystemTime>,
}

impl LiveSecret {
    /// The values, read again when they're too old. When that fails, the last ones stay in use:
    /// they may still work. Waits for a read in progress.
    fn values(&self) -> Values {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(h) = &*held
            && h.until.is_none_or(|t| SystemTime::now() < t)
        {
            return h.values.clone();
        }
        let mut values = (self.read)();
        let mut after = self.after;
        if values.is_empty() {
            after = after.map(|a| a.min(RETRY));
            values = held.take().map(|h| h.values).unwrap_or_default();
        }
        *held = Some(Held {
            values: values.clone(),
            until: after.and_then(|a| SystemTime::now().checked_add(a)),
        });
        values
    }
}

/// The sandbox's secrets, asked for a value on every request that uses one.
struct Live(Vec<LiveSecret>);

impl CredentialResolver for Live {
    fn resolve(&self, request: &CredentialRequest) -> Result<Zeroizing<String>, ResolveError> {
        (self.0.iter())
            .find(|s| s.bindings.contains(&request.binding))
            .and_then(|s| s.values().remove(&request.binding))
            .ok_or(ResolveError::Unknown)
    }
}

/// The flow's name, or its address.
fn host(f: &Flow) -> String {
    f.name.clone().unwrap_or_else(|| f.ip.to_string())
}

fn decode_token(hex: &str) -> Result<[u8; 32]> {
    hex::decode(hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .context("the egress token is not 64 hex digits")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_over_the_limit_is_emptied_and_appended_to() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("egress.log");
        let open = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .clone();
        let log = open.open(&path).unwrap();
        writeln!(&log, "deny a:1").unwrap();
        cap_log(&log).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "deny a:1\n");
        log.set_len(LOG_MAX + 1).unwrap();
        cap_log(&log).unwrap();
        writeln!(&log, "deny b:1").unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "egress: emptied this log, it was over 10 MiB\ndeny b:1\n"
        );
    }

    #[test]
    fn the_soft_fd_limit_rises_to_the_hard_limit_or_the_cap() {
        assert_eq!(wanted_soft(256, u64::MAX), Some(FD_CAP));
        assert_eq!(wanted_soft(256, 4096), Some(4096));
        assert_eq!(wanted_soft(4096, 4096), None);
        assert_eq!(wanted_soft(20000, u64::MAX), None);
    }

    fn ask(live: &Live, binding: &str) -> Option<String> {
        let req = CredentialRequest {
            machine: "m".into(),
            binding: binding.into(),
            host: "h".into(),
            port: 443,
            method: "GET".into(),
            path: "/".into(),
        };
        live.resolve(&req).ok().map(|v| v.to_string())
    }

    /// `a` gives `v1`, `v2`, …, but nothing on its `fails`th read.
    fn live(after: Option<Duration>, fails: u32) -> Live {
        let reads = std::sync::atomic::AtomicU32::new(0);
        let read = move || {
            let n = 1 + reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let value = (n != fails).then(|| ("a".into(), Zeroizing::new(format!("v{n}"))));
            value.into_iter().collect()
        };
        Live(vec![LiveSecret {
            bindings: vec!["a".into()],
            after,
            read: Box::new(read),
            held: Mutex::default(),
        }])
    }

    fn age(live: &Live, by: Duration) {
        let mut held = live.0[0].held.lock().unwrap();
        let until = &mut held.as_mut().unwrap().until;
        *until = until.map(|t| t - by);
    }

    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn an_old_value_is_read_again_on_use() {
        let live = live(Some(HOUR), 0);
        assert_eq!(ask(&live, "a").unwrap(), "v1");
        age(&live, HOUR / 2);
        assert_eq!(ask(&live, "a").unwrap(), "v1");
        age(&live, HOUR / 2);
        assert_eq!(ask(&live, "a").unwrap(), "v2");
    }

    #[test]
    fn a_failed_read_keeps_the_last_value_and_is_tried_again_soon() {
        let live = live(Some(HOUR), 2);
        assert_eq!(ask(&live, "a").unwrap(), "v1");
        age(&live, HOUR);
        assert_eq!(ask(&live, "a").unwrap(), "v1");
        assert_eq!(ask(&live, "a").unwrap(), "v1");
        age(&live, RETRY);
        assert_eq!(ask(&live, "a").unwrap(), "v3");
    }

    #[test]
    fn on_demand_reads_each_time_and_a_stored_value_once() {
        let each = live(Some(Duration::ZERO), 0);
        assert_eq!(ask(&each, "a").unwrap(), "v1");
        assert_eq!(ask(&each, "a").unwrap(), "v2");
        let stored = live(None, 0);
        assert_eq!(ask(&stored, "a").unwrap(), "v1");
        age(&stored, HOUR);
        assert_eq!(ask(&stored, "a").unwrap(), "v1");
    }

    #[test]
    fn a_binding_without_a_value_is_unknown() {
        assert_eq!(ask(&live(None, 1), "a"), None);
        assert_eq!(ask(&live(None, 0), "b"), None);
    }

    #[test]
    fn token_decodes_64_hex_digits_only() {
        assert_eq!(decode_token(&"ab".repeat(32)).unwrap(), [0xab; 32]);
        assert!(decode_token("ab").is_err());
        assert!(decode_token(&"zz".repeat(32)).is_err());
    }
}

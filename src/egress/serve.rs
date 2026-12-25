//! `_serve egress SANDBOX`: the interceptor a hosted sandbox's egress unit runs.

use super::filter::{Filter, PolicySource, Restart, connection};
use super::rules;
use super::{load_ca, policy, token};
use crate::cli::Ctx;
use crate::sandbox;
use crate::secrets::{SecretsFile, resolve::start_env};
use crate::smolvm::{Credential, Runner};
use anyhow::{Context, Result, anyhow, bail};
use egress_front::{
    CredentialRequest, CredentialResolver, Decision, Flow, InterceptorConfig, ResolveError,
    StaticResolver, Zeroizing, activated_listener, serve,
};
use std::io::Write;
use std::os::fd::AsFd;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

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
        tracing::debug!(flow = %shown(f), port = f.port, ?decision, %reason, "egress flow");
        if decision == Decision::Deny {
            eprintln!("{}", deny_line(f, &reason));
        }
        decision
    });
    let values = Arc::new(OnceLock::new());
    let resolver = Arc::new(Late(values.clone()));
    // Serves while the secrets are read: a slow one holds up only the requests that use a secret.
    let server = std::thread::spawn(move || serve(listener, token, config, resolver, decide));
    let pairs = read_secrets(ctx, name, &secrets, &sb.meta);
    let _ = values.set(
        registries
            .values
            .into_iter()
            .fold(resolver_of(pairs), |r, (name, value)| r.with(name, value)),
    );
    server
        .join()
        .map_err(|_| anyhow!("the egress interceptor panicked"))?
        .context("egress interceptor failed to start")
}

/// The sandbox's secrets by env var, read now. Reports those without a value in the log (the
/// unit's stderr) and in `unresolved_file`: names only, never values.
fn read_secrets<R: Runner>(
    ctx: &Ctx<R>,
    name: &str,
    secrets: &SecretsFile,
    meta: &sandbox::Meta,
) -> Vec<(String, String)> {
    let (pairs, missing) = start_env(secrets, meta, ctx.store.as_ref(), false);
    for var in missing {
        eprintln!("egress: no value for {var}; requests using it will fail");
    }
    // For the start that started this process to tell the user (`provision::egress_warnings`).
    let unresolved = crate::secrets::resolve::unresolved(secrets, meta, &pairs);
    let text: String = unresolved.iter().map(|n| format!("{n}\n")).collect();
    let file = super::unresolved_file(&ctx.paths, name);
    // Only a report: the process serves without it.
    if let Err(e) = crate::config::write_atomic(
        &file,
        text.as_bytes(),
        None,
        crate::config::Symlink::Replace,
    ) {
        eprintln!("egress: writing {}: {e:#}", file.display());
    }
    pairs
}

/// The values once they're read; a request that needs one waits until then.
struct Late(Arc<OnceLock<StaticResolver>>);

impl CredentialResolver for Late {
    fn resolve(&self, request: &CredentialRequest) -> Result<Zeroizing<String>, ResolveError> {
        self.0.wait().resolve(request)
    }
}

/// The log line for a denied flow. The name is the guest's, so it's capped at a DNS name's length
/// and escaped: a newline or terminal escape in an SNI can't forge or hide log lines.
fn deny_line(f: &Flow, reason: &str) -> String {
    format!("deny {}:{}: {reason}", shown(f), f.port)
}

/// The flow's name, capped and escaped (see `deny_line`), or its address.
fn shown(f: &Flow) -> String {
    f.name.as_ref().map_or_else(
        || f.ip.to_string(),
        |n| n.chars().take(253).flat_map(char::escape_debug).collect(),
    )
}

/// Values keyed by binding name; a variable with no value stays absent, so its requests fail.
fn resolver_of(pairs: Vec<(String, String)>) -> StaticResolver {
    pairs
        .into_iter()
        .fold(StaticResolver::new(), |r, (var, value)| {
            r.with(Credential::binding(&var), value)
        })
}

fn decode_token(hex: &str) -> Result<[u8; 32]> {
    crate::util::unhex(hex)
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

    fn ask(r: &dyn CredentialResolver, binding: &str) -> bool {
        let req = CredentialRequest {
            machine: "m".into(),
            binding: binding.into(),
            host: "h".into(),
            port: 443,
            method: "GET".into(),
            path: "/".into(),
        };
        r.resolve(&req).is_ok()
    }

    #[test]
    fn bindings_resolve_by_their_variable() {
        let r = resolver_of(vec![("GH_TOKEN".into(), "v".into())]);
        assert!(ask(&r, "gh_token"));
        assert!(!ask(&r, "other_token"));
    }

    #[test]
    fn a_request_waits_for_the_secrets_to_be_read() {
        let values = Arc::new(OnceLock::new());
        let late = Late(values.clone());
        let asked = std::thread::spawn(move || ask(&late, "gh_token"));
        std::thread::sleep(Duration::from_millis(50));
        assert!(!asked.is_finished());
        let _ = values.set(resolver_of(vec![("GH_TOKEN".into(), "v".into())]));
        assert!(asked.join().unwrap());
    }

    #[test]
    fn a_guest_name_cant_forge_log_lines() {
        let f = Flow {
            name: Some(format!(
                "a.com\ndeny x.com:443: forged\u{1b}[2K{}",
                "z".repeat(400)
            )),
            kind: egress_front::FlowKind::Other,
            ip: "192.0.2.1".parse().unwrap(),
            port: 443,
        };
        let line = deny_line(&f, "why");
        assert!(!line.contains('\n') && !line.contains('\u{1b}'), "{line}");
        assert!(
            line.starts_with(r"deny a.com\ndeny x.com:443: forged\u{1b}[2K"),
            "{line}"
        );
        assert!(line.len() < 300, "{line}");
        assert!(line.ends_with(":443: why"), "{line}");
    }

    #[test]
    fn token_decodes_64_hex_digits_only() {
        assert_eq!(decode_token(&"ab".repeat(32)).unwrap(), [0xab; 32]);
        assert!(decode_token("ab").is_err());
        assert!(decode_token(&"zz".repeat(32)).is_err());
    }
}

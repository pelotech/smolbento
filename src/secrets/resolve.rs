//! Turns a secret's source into its value, at sandbox start.

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use super::services::Service;
use super::store::SecretStore;
use super::{SecretEntry, SecretsFile, Source};
use crate::sandbox::Meta;

/// How long a secret's command may take, a prompt to unlock a password manager included.
const LIMIT: Duration = Duration::from_secs(60);

/// Runs `program` from a fresh temporary directory (as sbx does), removed when it finishes. One
/// still running after `limit` is killed: a start would otherwise wait for it forever.
fn output(program: &str, args: &[&str], limit: Duration) -> Result<String> {
    let dir = tempfile::tempdir().context("creating a working directory for the secret")?;
    let until = Instant::now() + limit;
    // Not in its own process group: a command that asks on the terminal would be stopped.
    let mut child = Command::new(program)
        .args(args)
        .current_dir(dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {program}"))?;
    let stdout = read_all(child.stdout.take().expect("piped stdout"));
    let stderr = read_all(child.stderr.take().expect("piped stderr"));
    let late = || format!("{program} didn't finish in {} seconds", limit.as_secs());
    let Some(status) = crate::util::wait_until(&mut child, until)? else {
        let _ = child.kill();
        let _ = child.wait();
        bail!(late());
    };
    // A process it left behind can hold its output open.
    let text = |rx: mpsc::Receiver<Vec<u8>>| {
        rx.recv_timeout(until.saturating_duration_since(Instant::now()))
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .with_context(late)
    };
    if !status.success() {
        bail!("{program} failed: {}", first_line(&text(stderr)?));
    }
    Ok(text(stdout)?.trim_end_matches(['\n', '\r']).to_string())
}

/// Reads `r` to its end on a thread, so a full pipe never blocks the command.
fn read_all(mut r: impl Read + Send + 'static) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = r.read_to_end(&mut bytes);
        let _ = tx.send(bytes);
    });
    rx
}

/// The first non-empty line of a command's stderr, at most 200 characters: enough to say what
/// went wrong without copying everything a command printed (maybe a token) into an error.
fn first_line(stderr: &str) -> String {
    const MAX: usize = 200;
    let line = stderr
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    match line.char_indices().nth(MAX) {
        Some((cut, _)) => format!("{}…", &line[..cut]),
        None => line.to_string(),
    }
}

/// The command that reads a reference: `op read` for `op://…`, or `aws secretsmanager` for a
/// Secrets Manager ARN of any partition. Also how `secret set --ref` validates one.
pub(crate) fn ref_command(reference: &str) -> Result<(&'static str, Vec<String>)> {
    if reference.starts_with("op://") {
        return Ok(("op", vec!["read".into(), reference.into()]));
    }
    let parts: Vec<&str> = reference.split(':').collect();
    if parts.len() < 6
        || parts[0] != "arn"
        || parts[1].is_empty()
        || parts[2] != "secretsmanager"
        || parts[3].is_empty()
    {
        bail!("unsupported reference (use op://… or an AWS Secrets Manager ARN)");
    }
    let args = [
        "secretsmanager",
        "get-secret-value",
        "--region",
        parts[3],
        "--secret-id",
        reference,
        "--query",
        "SecretString",
        "--output",
        "text",
    ];
    Ok(("aws", args.map(String::from).to_vec()))
}

pub fn resolve(entry: &SecretEntry, store: &dyn SecretStore) -> Result<String> {
    let value = match &entry.source {
        Source::Keychain => store.get(&entry.account())?.with_context(|| {
            format!(
                "no stored value for {} ({})",
                entry.service,
                store.describe()
            )
        })?,
        Source::Ref { reference } => {
            let (program, args) = ref_command(reference)?;
            output(
                program,
                &args.iter().map(String::as_str).collect::<Vec<_>>(),
                LIMIT,
            )?
        }
        Source::Command { command } => output("sh", &["-c", command], LIMIT)?,
    };
    if value.is_empty() {
        bail!("the {} secret resolved to an empty value", entry.service);
    }
    Ok(value)
}

/// One bound service's env vars (its own, then kit ones bound to it, `sbx.credential-service.*`)
/// with their values, formatted as recorded. `install`: also the install-only vars. A secret
/// that's gone or can't be read only warns, and gives none.
fn service_env(
    secrets: &SecretsFile,
    meta: &Meta,
    name: &str,
    store: &dyn SecretStore,
    install: bool,
) -> Vec<(String, String)> {
    let sandbox = meta.name.as_str();
    let entry = secrets.entry_for(sandbox, meta.fork_of.as_deref(), name);
    let (Some(service), Some(entry)) = (secrets.service(name), entry) else {
        crate::warning!(
            "{sandbox} was created with a {name} secret that's no longer set; requests using it will fail"
        );
        return Vec::new();
    };
    let vars = bound_vars(&service, meta, name, install);
    if vars.is_empty() {
        return Vec::new();
    }
    match resolve(entry, store) {
        Ok(value) => with_value(meta, vars, &value),
        Err(e) => {
            crate::warning!("{name} secret for {sandbox}: {e:#}; requests using it will fail");
            Vec::new()
        }
    }
}

/// Service `name`'s env vars in `meta`: its own, then kit ones bound to it
/// (`sbx.credential-service.*`). `install`: also the install-only vars.
pub fn bound_vars<'a>(
    service: &'a Service,
    meta: &'a Meta,
    name: &str,
    install: bool,
) -> Vec<&'a String> {
    service
        .env_vars
        .iter()
        .chain(
            meta.rec
                .credential_services
                .iter()
                .filter(|(_, s)| *s == name)
                .map(|(v, _)| v),
        )
        .filter(|v| install || !meta.rec.credential_install.contains(v))
        .collect()
}

/// Each of `vars` with `value`, formatted as `meta` records.
pub fn with_value(meta: &Meta, vars: Vec<&String>, value: &str) -> Vec<(String, String)> {
    vars.into_iter()
        .map(|v| {
            let value = match meta.rec.credential_formats.get(v) {
                Some(f) => f.apply(value),
                None => value.to_string(),
            };
            (v.clone(), value)
        })
        .collect()
}

/// What a sandbox's `machine start` gets for its secrets: each bound service's env vars (and kit
/// vars bound to it, `sbx.credential-service.*`) with their values, formatted as recorded; and the
/// recorded vars that have no value now, which must be removed from smolvm's own environment so
/// none comes from the host shell. `install`: the first start, which also gets install-only vars.
/// A secret that's gone or can't be read only warns: requests using it will fail.
pub fn start_env(
    secrets: &SecretsFile,
    meta: &Meta,
    store: &dyn SecretStore,
    install: bool,
) -> (Vec<(String, String)>, Vec<String>) {
    let sandbox = meta.name.as_str();
    let mut env = Vec::new();
    for name in &meta.rec.secrets {
        env.extend(service_env(secrets, meta, name, store, install));
    }
    // A `--static-mcp` server's header secrets (`sbx.mcp-secret.*`, which only `--static-mcp`
    // writes): each a global `mcp:<server>:<name>` secret bound to its own env var.
    for (var, secret) in &meta.rec.mcp_secrets {
        match secrets.global_entry(secret).map(|e| resolve(e, store)) {
            Some(Ok(value)) => env.push((var.clone(), value)),
            Some(Err(e)) => crate::warning!(
                "MCP secret {secret} for {sandbox}: {e:#}; requests using it will fail"
            ),
            None => crate::warning!(
                "{sandbox} was created with MCP secret {secret} that's no longer set; \
                 requests using it will fail"
            ),
        }
    }
    // Recorded env vars without a value, even of services secrets.toml no longer defines, and
    // install-only and kit ones: none may come from the host shell's environment instead.
    let mut remove: Vec<String> = meta
        .rec
        .credential_env
        .iter()
        .chain(&meta.rec.credential_install)
        .chain(meta.rec.credential_services.keys())
        .chain(meta.rec.mcp_secrets.keys())
        .filter(|v| !env.iter().any(|(k, _)| k == *v))
        .cloned()
        .collect();
    remove.sort();
    remove.dedup();
    (env, remove)
}

/// The ref and command secrets bound to `meta` that `env` (`start_env`'s, without install-only
/// vars) has no value for: what a hosted sandbox's egress process reports, since it runs them
/// without the shell's environment. Names only.
pub fn unresolved(secrets: &SecretsFile, meta: &Meta, env: &[(String, String)]) -> Vec<String> {
    let sandbox = meta.name.as_str();
    let has = |v: &String| env.iter().any(|(k, _)| k == v);
    let not_stored = |e: Option<&SecretEntry>| e.is_some_and(|e| e.source != Source::Keychain);
    let services = meta.rec.secrets.iter().filter(|name| {
        let entry = secrets.entry_for(sandbox, meta.fork_of.as_deref(), name);
        let unset = secrets.service(name).is_some_and(|s| {
            let vars = bound_vars(&s, meta, name, false);
            !vars.is_empty() && !vars.into_iter().any(has)
        });
        not_stored(entry) && unset
    });
    let mcp = (meta.rec.mcp_secrets.iter())
        .filter(|(var, secret)| not_stored(secrets.global_entry(secret)) && !has(var))
        .map(|(_, secret)| secret);
    services.chain(mcp).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::Recorded;
    use crate::secrets::store::MemoryStore;
    use crate::secrets::{SecretEntry, Source};

    #[test]
    fn a_command_that_never_finishes_fails_at_its_limit() {
        // The second leaves a process behind that holds the output open.
        for script in ["exec sleep 30", "sleep 30 & echo x"] {
            let begun = Instant::now();
            let e = output("sh", &["-c", script], Duration::from_secs(1)).unwrap_err();
            assert_eq!(e.to_string(), "sh didn't finish in 1 seconds", "{script}");
            assert!(begun.elapsed() < Duration::from_secs(10), "{script}");
        }
        // More than a pipe holds.
        let big = output("sh", &["-c", "head -c 300000 /dev/zero"], LIMIT).unwrap();
        assert_eq!(big.len(), 300_000);
    }

    #[test]
    fn start_env_passes_bound_values_and_removes_the_rest() {
        let store = MemoryStore::default();
        let entry = SecretEntry {
            service: "github".into(),
            scope: crate::secrets::scope_for(None),
            source: Source::Keychain,
        };
        store.set(&entry.account(), "tok").unwrap();
        let mut secrets = SecretsFile::default();
        secrets.set(entry);
        // GITHUB_TOKEN is install-only; openai's secret isn't set any more.
        let meta = Meta {
            rec: Recorded {
                secrets: vec!["github".into(), "openai".into()],
                credential_env: vec!["GH_TOKEN".into(), "OPENAI_API_KEY".into()],
                credential_install: vec!["GITHUB_TOKEN".into()],
                ..Default::default()
            },
            name: "s".into(),
            ..Default::default()
        };
        let (env, remove) = start_env(&secrets, &meta, &store, false);
        assert_eq!(env, [("GH_TOKEN".to_string(), "tok".to_string())]);
        assert_eq!(remove, ["GITHUB_TOKEN", "OPENAI_API_KEY"]);
        let (env, remove) = start_env(&secrets, &meta, &store, true);
        assert_eq!(
            env,
            [
                ("GH_TOKEN".to_string(), "tok".to_string()),
                ("GITHUB_TOKEN".to_string(), "tok".to_string())
            ]
        );
        assert_eq!(remove, ["OPENAI_API_KEY"]);
    }

    /// What a hosted sandbox's egress process reports: the ref and command secrets that gave it
    /// no value (a stored value that's missing isn't about its environment).
    #[test]
    fn unresolved_names_the_ref_and_command_secrets_without_a_value() {
        let mut secrets = SecretsFile::default();
        for (service, source) in [
            (
                "github",
                Source::Command {
                    command: "x".into(),
                },
            ),
            ("openai", Source::Keychain),
            (
                "groq",
                Source::Command {
                    command: "y".into(),
                },
            ),
        ] {
            secrets.set(SecretEntry {
                service: service.into(),
                scope: crate::secrets::scope_for(None),
                source,
            });
        }
        let meta = Meta {
            rec: Recorded {
                secrets: vec!["github".into(), "groq".into(), "openai".into()],
                ..Default::default()
            },
            name: "s".into(),
            ..Default::default()
        };
        let env = [("GROQ_API_KEY".to_string(), "v".to_string())];
        assert_eq!(unresolved(&secrets, &meta, &env), ["github"]);
    }

    #[test]
    fn mcp_secrets_resolve_at_start_and_are_removed_when_gone() {
        let store = MemoryStore::default();
        let entry = SecretEntry {
            service: "mcp:linear:api-key".into(),
            scope: crate::secrets::scope_for(None),
            source: Source::Keychain,
        };
        store.set(&entry.account(), "tok").unwrap();
        let mut secrets = SecretsFile::default();
        secrets.set(entry);
        let bound = std::collections::BTreeMap::from([(
            "SBX_MCP_LINEAR_API_KEY".to_string(),
            "mcp:linear:api-key".to_string(),
        )]);
        let meta = Meta {
            rec: Recorded {
                credential_env: vec!["SBX_MCP_LINEAR_API_KEY".into()],
                mcp_secrets: bound.clone(),
                ..Default::default()
            },
            name: "s".into(),
            ..Default::default()
        };
        let (env, remove) = start_env(&secrets, &meta, &store, false);
        assert_eq!(
            env,
            [("SBX_MCP_LINEAR_API_KEY".to_string(), "tok".to_string())]
        );
        assert!(remove.is_empty(), "{remove:?}");
        // Only what `--static-mcp` recorded gets the value: the same binding among a kit's
        // credential services (which kits write) gets nothing.
        let kit = Meta {
            rec: Recorded {
                credential_env: vec!["SBX_MCP_LINEAR_API_KEY".into()],
                credential_services: bound,
                ..Default::default()
            },
            name: "s".into(),
            ..Default::default()
        };
        let (env, remove) = start_env(&secrets, &kit, &store, false);
        assert!(env.is_empty(), "{env:?}");
        assert_eq!(remove, ["SBX_MCP_LINEAR_API_KEY"]);
        // The secret was removed since: the start goes on, without the value.
        let (env, remove) = start_env(&SecretsFile::default(), &meta, &store, false);
        assert!(env.is_empty(), "{env:?}");
        assert_eq!(remove, ["SBX_MCP_LINEAR_API_KEY"]);
    }

    fn e(source: Source) -> SecretEntry {
        SecretEntry {
            service: "github".into(),
            scope: "global".into(),
            source,
        }
    }

    #[test]
    fn ref_commands_take_the_region_from_the_arn() {
        for (arn, region) in [
            (
                "arn:aws:secretsmanager:us-east-1:123:secret:x-AbC",
                "us-east-1",
            ),
            (
                "arn:aws-us-gov:secretsmanager:us-gov-west-1:123:secret:x",
                "us-gov-west-1",
            ),
        ] {
            let (program, a) = ref_command(arn).unwrap();
            assert_eq!(program, "aws");
            let i = a.iter().position(|x| x == "--region").unwrap();
            assert_eq!(a[i + 1], region);
            assert!(a.contains(&arn.to_string()));
        }
        for bad in [
            "arn:aws:s3:::bucket",
            "arn:aws:secretsmanager::1:secret:x",
            "arn::secretsmanager:us-east-1:1:secret:x",
            "arn:aws:secretsmanager",
            "nra:aws:secretsmanager:us-east-1:1:secret:x",
            "vault://x",
        ] {
            assert!(ref_command(bad).is_err(), "{bad}");
        }
        assert_eq!(
            ref_command("op://P/c/credential").unwrap(),
            (
                "op",
                vec!["read".to_string(), "op://P/c/credential".to_string()]
            )
        );
    }

    #[test]
    fn a_failing_command_shows_only_the_start_of_its_stderr() {
        let store = MemoryStore::default();
        let err = |command: &str| {
            resolve(
                &e(Source::Command {
                    command: command.into(),
                }),
                &store,
            )
            .unwrap_err()
            .to_string()
        };
        let msg = err("printf 'bad thing\\ntoken-on-line-2\\n' >&2; exit 1");
        assert!(
            msg.contains("bad thing") && !msg.contains("token-on-line-2"),
            "{msg}"
        );
        let msg = err("i=0; while [ $i -lt 300 ]; do printf é; i=$((i+1)); done >&2; exit 1");
        assert!(msg.ends_with('…'), "{msg}");
        assert_eq!(msg.chars().filter(|c| *c == 'é').count(), 200, "{msg}");
    }

    #[test]
    fn commands_run_in_a_fresh_temporary_directory() {
        let store = MemoryStore::default();
        let dir = resolve(
            &e(Source::Command {
                command: "pwd -P".into(),
            }),
            &store,
        )
        .unwrap();
        let cwd = std::env::current_dir().unwrap().canonicalize().unwrap();
        assert_ne!(std::path::Path::new(&dir), cwd);
        assert!(!std::path::Path::new(&dir).exists(), "{dir} was removed");
    }

    #[test]
    fn keychain_command_and_errors() {
        let store = MemoryStore::default();
        store.set("global/github", "from-store").unwrap();
        assert_eq!(resolve(&e(Source::Keychain), &store).unwrap(), "from-store");
        let v = resolve(
            &e(Source::Command {
                command: "printf 'tok-1\\n'".into(),
            }),
            &store,
        )
        .unwrap();
        assert_eq!(v, "tok-1");
        let err = resolve(
            &e(Source::Command {
                command: "echo nope >&2; exit 3".into(),
            }),
            &store,
        )
        .unwrap_err();
        assert!(err.to_string().contains("nope"), "{err}");
        assert!(
            resolve(
                &e(Source::Command {
                    command: "true".into()
                }),
                &store
            )
            .is_err(),
            "empty value"
        );
        assert!(
            resolve(
                &e(Source::Ref {
                    reference: "vault://x".into()
                }),
                &store
            )
            .is_err()
        );
        assert!(resolve(&e(Source::Keychain), &MemoryStore::default()).is_err());
    }
}

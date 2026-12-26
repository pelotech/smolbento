//! `secret set SERVICE --oauth`: a subscription login held by the agent installed on the host. That
//! agent signs in, renews the login and keeps it; bento only takes the current access token.
//! Here `openai`, Codex's ChatGPT login.

mod antigravity;

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Context, Result, bail};

/// How long a token is used before the agent is asked again: Codex and agy renew one only in the
/// token's last 5 minutes, so a longer time could leave a sandbox with an expired one.
pub const REFRESH: Duration = Duration::from_secs(4 * 60);

const LIMIT: Duration = Duration::from_secs(30);

/// Codex's own interface for editors: one JSON message per line.
const ASK: &str = r#"{"id":1,"method":"initialize","params":{"clientInfo":{"name":"bento","version":"0"}}}
{"method":"initialized"}
{"id":2,"method":"getAuthStatus","params":{"includeToken":true}}
"#;

/// Signs in on the host unless `service`'s agent is signed in already, then checks for a token.
pub fn sign_in(service: &str, can_prompt: bool) -> Result<()> {
    match service {
        "antigravity" => agent_sign_in("agy", &["login", "--status"], can_prompt)?,
        _ => agent_sign_in("codex", &["login", "status"], can_prompt)?,
    }
    token(service).map(drop)
}

/// The login's access token, renewed first when it's about to expire.
pub fn token(service: &str) -> Result<String> {
    match service {
        "openai" => codex_token(),
        "antigravity" => antigravity::token(),
        _ => bail!("{service} has no subscription login"),
    }
}

/// `agent` is the program; `status` its arguments that succeed only when it's signed in.
fn agent_sign_in(agent: &str, status: &[&str], can_prompt: bool) -> Result<()> {
    let signed_in = Command::new(agent)
        .args(status)
        .stdin(Stdio::null())
        .output()
        .with_context(|| {
            format!("--oauth uses the {agent} on this machine to sign in; install it first")
        })?;
    if !signed_in.status.success() {
        if !can_prompt {
            bail!(
                "{agent} isn't signed in, and there's no terminal to do it on; run `{agent} login`"
            );
        }
        if !Command::new(agent).arg("login").status()?.success() {
            bail!("`{agent} login` failed");
        }
    }
    Ok(())
}

fn codex_token() -> Result<String> {
    let home = match std::env::var_os("CODEX_HOME").filter(|h| !h.is_empty()) {
        Some(home) => PathBuf::from(home),
        None => std::env::home_dir()
            .context("no home directory")?
            .join(".codex"),
    };
    token_from(Path::new("codex"), &home, LIMIT)
}

fn token_from(codex: &Path, home: &Path, limit: Duration) -> Result<String> {
    // One at a time: two renewing at once would use the same renewal token twice.
    let lock = std::fs::File::open(home)
        .with_context(|| format!("no Codex login in {}; run `codex login`", home.display()))?;
    lock.lock().context("waiting for another Codex renewal")?;
    let mut child = Command::new(codex)
        .arg("app-server")
        .current_dir(home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("running codex")?;
    // Kept open until the answer: Codex exits when it closes.
    let mut stdin = child.stdin.take().expect("piped stdin");
    let _ = stdin.write_all(ASK.as_bytes());
    let stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let answer = (stdout.lines().map_while(Result::ok))
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(&l).ok())
            .find(|m| m["id"] == 2);
        let _ = tx.send(answer);
    });
    let answer = rx.recv_timeout(limit);
    let _ = child.kill();
    let _ = child.wait();
    let answer = answer
        .with_context(|| format!("codex didn't answer in {} seconds", limit.as_secs()))?
        .context("codex gave no answer; is it up to date?")?;
    let result = &answer["result"];
    // Never quotes the answer: it may hold the token.
    match (result["authMethod"].as_str(), result["authToken"].as_str()) {
        (Some("chatgpt"), Some(token)) if !token.is_empty() => Ok(token.to_string()),
        (Some("chatgpt"), _) => bail!("Codex couldn't renew its login; run `codex login`"),
        _ => bail!("Codex isn't signed in with ChatGPT; run `codex login`"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// `token_from` a stand-in Codex that prints `lines` once asked, then waits for its stdin to
    /// close as the real one does.
    fn ask(lines: &str) -> Result<String> {
        let dir = tempfile::tempdir().unwrap();
        let codex = dir.path().join("codex");
        let script =
            format!("#!/bin/sh\nread a; read b; read c\ncat <<'X'\n{lines}\nX\ncat >/dev/null\n");
        std::fs::write(&codex, script).unwrap();
        std::fs::set_permissions(&codex, std::fs::Permissions::from_mode(0o755)).unwrap();
        token_from(&codex, dir.path(), Duration::from_secs(2))
    }

    #[test]
    fn the_token_is_in_the_second_answer() {
        let first = r#"{"id":1,"result":{}}"#;
        let answer = |method: &str, token: &str| {
            ask(&format!(
                r#"{first}
{{"method":"other"}}
{{"id":2,"result":{{"authMethod":{method},"authToken":{token}}}}}"#
            ))
            .map_err(|e| e.to_string())
        };
        assert_eq!(answer(r#""chatgpt""#, r#""tok""#).unwrap(), "tok");
        for (method, token, error) in [
            (r#""chatgpt""#, "null", "couldn't renew"),
            (r#""apikey""#, r#""sk-secret""#, "isn't signed in"),
            ("null", "null", "isn't signed in"),
        ] {
            let e = answer(method, token).unwrap_err();
            assert!(e.contains(error) && !e.contains("sk-secret"), "{e}");
        }
        let e = ask(first).unwrap_err().to_string();
        assert!(e.contains("didn't answer in 2 seconds"), "{e}");
    }
}

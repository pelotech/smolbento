//! `secret set antigravity --oauth`: the Google login of the host's `agy`. `agy` renews it and saves
//! it; bento reads only the current access token. The `antigravity-login` kit uses it.
//!
//! Google's terms may not allow this. To remove it: this file, its arms in `login.rs`, the
//! `antigravity` service and the kit.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use base64::Engine;
use serde::Deserialize;

use crate::util::run_limited;

#[derive(Deserialize)]
struct Saved {
    token: Token,
}

#[derive(Deserialize)]
struct Token {
    access_token: String,
    expiry: String,
}

/// `agy` renews a token in its last 5 minutes. One with more left outlasts `login::REFRESH`.
const RENEWS: Duration = Duration::from_secs(5 * 60);

pub fn sign_in(can_prompt: bool) -> Result<()> {
    let status = Command::new("agy")
        .args(["login", "--status"])
        .stdin(Stdio::null())
        .output()
        .context("--oauth uses the agy on this machine to sign in; install it first")?;
    if !status.status.success() {
        if !can_prompt {
            bail!("agy isn't signed in, and there's no terminal to do it on; run `agy login`");
        }
        if !Command::new("agy").arg("login").status()?.success() {
            bail!("`agy login` failed");
        }
    }
    Ok(())
}

pub fn token() -> Result<String> {
    let home = std::env::home_dir().context("no home directory")?;
    let dir = home.join(".gemini/antigravity-cli");
    // One renewal at a time.
    let lock = std::fs::File::open(&dir)
        .with_context(|| format!("no agy login in {}; run `agy login`", dir.display()))?;
    lock.lock().context("waiting for another agy renewal")?;
    fresh(
        || saved(&dir),
        || {
            // Any command that uses the login renews and saves it; whether it works doesn't matter.
            let mut agy = Command::new("agy");
            run_limited(agy.arg("models").current_dir(&dir), b"", RENEW_LIMIT).map(drop)
        },
    )
}

const RENEW_LIMIT: Duration = Duration::from_secs(30);

/// The access token `read` gives, after `renew` when it's about to expire.
fn fresh(read: impl Fn() -> Result<String>, renew: impl Fn() -> Result<()>) -> Result<String> {
    let current = |left: Duration| -> Result<Option<String>> {
        // Never quotes the text: it holds the login.
        let Ok(Saved { token }) = serde_json::from_str(&read()?) else {
            bail!("agy's saved login isn't in a form bento knows");
        };
        let expiry = humantime::parse_rfc3339(&token.expiry)
            .ok()
            .or_else(|| parse_offset(&token.expiry))
            .context("agy's saved login has no readable expiry")?;
        Ok((SystemTime::now() + left < expiry).then_some(token.access_token))
    };
    if let Some(token) = current(RENEWS)? {
        return Ok(token);
    }
    renew()?;
    current(Duration::ZERO)?.context("agy couldn't renew its login; run `agy login`")
}

/// An RFC 3339 time with an offset (`…+01:00`), which agy may save in local time.
fn parse_offset(text: &str) -> Option<SystemTime> {
    let at = text.len().checked_sub(6)?;
    let (time, offset) = (text.get(..at)?, text.get(at..)?);
    let (hours, minutes) = offset.get(1..)?.split_once(':')?;
    let seconds = hours.parse::<u64>().ok()? * 3600 + minutes.parse::<u64>().ok()? * 60;
    let utc = humantime::parse_rfc3339(&format!("{time}Z")).ok()?;
    match offset.as_bytes()[0] {
        b'+' => utc.checked_sub(Duration::from_secs(seconds)),
        b'-' => utc.checked_add(Duration::from_secs(seconds)),
        _ => None,
    }
}

/// The login as `agy` saved it: in a file when it has no keyring, else in the macOS keychain.
fn saved(dir: &Path) -> Result<String> {
    match std::fs::read_to_string(dir.join("antigravity-oauth-token")) {
        Ok(text) => return Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("reading agy's login"),
    }
    if !cfg!(target_os = "macos") {
        bail!("agy keeps its login in a keyring bento can't read on Linux yet");
    }
    let mut security = Command::new("/usr/bin/security");
    security.args([
        "find-generic-password",
        "-s",
        "gemini",
        "-a",
        "antigravity",
        "-w",
    ]);
    let out = run_limited(&mut security, b"", crate::util::COMMAND_LIMIT)?
        .filter(|o| o.status.success())
        .context("no agy login in the keychain; run `agy login`")?;
    decode(String::from_utf8_lossy(&out.stdout).trim())
}

/// Undoes the wrapping agy's keyring library puts on a value.
fn decode(text: &str) -> Result<String> {
    let Some(encoded) = text.strip_prefix("go-keyring-base64:") else {
        return Ok(text.to_string());
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()
        .and_then(|b| String::from_utf8(b).ok());
    bytes.context("agy's saved login isn't in a form bento knows")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn login(token: &str, left: i64) -> String {
        let now = SystemTime::now();
        let by = Duration::from_secs(left.unsigned_abs());
        let expiry = if left < 0 { now - by } else { now + by };
        let expiry = humantime::format_rfc3339_nanos(expiry);
        format!(r#"{{"token":{{"access_token":"{token}","expiry":"{expiry}"}},"auth_method":"x"}}"#)
    }

    #[test]
    fn a_token_about_to_expire_is_renewed_first() {
        for (left, renewed_left, want) in [
            (3600, 3600, Some("old")),
            (200, 3600, Some("new")),
            (-60, 3600, Some("new")),
            // Not renewed, but still good for now.
            (200, 200, Some("new")),
            (-60, -60, None),
        ] {
            let renewed = Cell::new(false);
            let read = || match renewed.get() {
                true => Ok(login("new", renewed_left)),
                false => Ok(login("old", left)),
            };
            let got = fresh(read, || {
                renewed.set(true);
                Ok(())
            });
            assert_eq!(got.ok().as_deref(), want, "{left}");
        }
        let e = fresh(|| Ok("ya29.secret".into()), || Ok(())).unwrap_err();
        assert!(!e.to_string().contains("secret"), "{e}");
    }

    #[test]
    fn times_with_an_offset_and_wrapped_logins_are_read() {
        let utc = humantime::parse_rfc3339("2026-12-25T20:00:00.5Z").unwrap();
        for text in ["2026-12-25T21:30:00.5+01:30", "2026-12-25T15:00:00.5-05:00"] {
            assert_eq!(parse_offset(text), Some(utc), "{text}");
        }
        assert_eq!(parse_offset("é+1:0"), None);
        assert_eq!(decode("go-keyring-base64:e30=").unwrap(), "{}");
        assert_eq!(decode("{}").unwrap(), "{}");
    }
}

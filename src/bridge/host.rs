//! The host commands behind the bridge (browser, clipboard) and when a session serves it.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};

use super::clipboard::{self, Grant, Store};
use super::http::{self, Handlers, Relay};
use super::listener::Server;
use super::relay::{self, Relays};
use crate::config::Settings;
use crate::sandbox::Sandbox;
use crate::smolvm::ProcessRunner;
use crate::util::wait_until;

/// Internal test overrides: a program run with the URL as its argument / the text on stdin.
const OPEN_CMD: &str = "SMOLBENTO_OPEN_CMD";
const COPY_CMD: &str = "SMOLBENTO_COPY_CMD";

/// Whether the host can open a browser: not over SSH, unless (on Linux) a display is forwarded.
/// sbx sets `SBX_NO_DISPLAY` in the same case.
pub fn has_display(env: &BTreeMap<String, String>, linux: bool) -> bool {
    let set = |k: &str| env.get(k).is_some_and(|v| !v.is_empty());
    !set("SSH_CONNECTION") || (linux && (set("DISPLAY") || set("WAYLAND_DISPLAY")))
}

/// What a sandbox may do on the host through the bridge: open URLs (`browser.enabled`, when its
/// kit asked to or `browser.always` is on) and use the clipboard (`clipboard::Grant`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Allowed {
    pub browser: bool,
    pub clipboard: Grant,
}

impl Allowed {
    pub fn new(settings: &Settings, sb: &Sandbox) -> Result<Allowed> {
        Ok(Allowed {
            browser: settings.bool("browser.enabled")?
                && (sb.meta.rec.open_url || settings.bool("browser.always")?),
            clipboard: Grant::new(settings, &sb.meta.rec)?,
        })
    }
}

/// Handlers that run the host's browser and clipboard commands, or the env overrides, and relay
/// login callbacks into the sandbox with the `smolvm` binary. With `linger` (the sandbox's relay
/// slot files) a login's relay outlives the handlers, for a process that serves one connection.
/// `socket` is the bridge's: the opened URLs are counted beside it.
pub fn handlers(
    env: &BTreeMap<String, String>,
    allowed: Allowed,
    smolvm: &crate::smolvm::locate::SmolvmCmd,
    sb: &Sandbox,
    socket: &Path,
    linger: Option<Vec<PathBuf>>,
) -> Handlers {
    let opens = opens_file(socket);
    let open_cmd = env.get(OPEN_CMD).cloned();
    let copy_cmd = env.get(COPY_CMD).cloned();
    Handlers {
        allowed,
        open: Box::new(move |url| {
            admit(
                &opens,
                SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
            )?;
            open_url(open_cmd.as_deref(), url)
        }),
        clipboard: match &sb.meta.rec.clipboard_dir {
            Some(dir) => Box::new(clipboard::Dir(dir.into())),
            None => Box::new(HostTools(copy_cmd)),
        },
        // As the session user: any user reaches the guest's loopback; the image may have no `agent`.
        relay: relay(smolvm, &sb.machine, sb.meta.rec.session_user(), linger),
    }
}

/// Starts the login callback relays; they stop when the handlers are dropped (the server stops).
/// Each replay is bounded: the guest is untrusted.
fn relay(
    smolvm: &crate::smolvm::locate::SmolvmCmd,
    machine: &str,
    user: &str,
    linger: Option<Vec<PathBuf>>,
) -> Relay {
    let runner = ProcessRunner::for_cmd(smolvm);
    let exec = Box::new(move |args: &[String]| {
        runner.run_bounded(args, relay::REPLAY_TIMEOUT, relay::MAX_REPLAY)
    });
    let relays = Relays::new(exec, machine, user);
    let relays = Mutex::new(match linger {
        Some(slots) => relays.lingering(slots),
        None => relays,
    });
    Box::new(move |port| {
        if let Some(warning) = relays.lock().ok().and_then(|mut r| r.start(port)) {
            eprintln!("{warning}");
        }
    })
}

/// Serves the sandbox's bridge for an attached session (`run`, `exec -it`) until the result is
/// dropped. `None` when the sandbox has no bridge, the host has no display, or another session
/// already serves it. Problems only warn: the session goes on and the shims fall back.
pub fn attach(
    env: &BTreeMap<String, String>,
    settings: &Settings,
    smolvm: &crate::smolvm::locate::SmolvmCmd,
    sb: &Sandbox,
) -> Option<Server> {
    if !sb.meta.bridge || sb.meta.service || !has_display(env, cfg!(target_os = "linux")) {
        return None;
    }
    let allowed = Allowed::new(settings, sb).unwrap_or_else(|e| {
        crate::warning!("not opening URLs or copying from the sandbox: {e:#}");
        Allowed::default()
    });
    let socket = super::host_socket(sb.name());
    let h = handlers(env, allowed, smolvm, sb, &socket, None);
    http::serve(&socket, h).unwrap_or_else(|e| {
        crate::warning!("{}: no browser and clipboard bridge: {e:#}", sb.name());
        None
    })
}

fn open_url(cmd: Option<&str>, url: &str) -> Result<()> {
    let program = cmd.unwrap_or(if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    });
    launch(program, &[url], OPEN_GRACE)
}

/// The most URLs a sandbox opens in a minute.
const MAX_OPENS: usize = 10;

/// Where the times of a bridge's opened URLs are kept, beside its `socket`.
pub fn opens_file(socket: &Path) -> PathBuf {
    socket.with_extension("opens")
}

/// Counts one more URL, or refuses it past `MAX_OPENS` in a minute. In a file, as a unit serves
/// each connection in its own process.
fn admit(file: &Path, now: u64) -> Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .open(file)?;
    f.lock()?;
    let mut times = String::new();
    f.read_to_string(&mut times)?;
    let recent: Vec<&str> = (times.lines())
        .filter(|t| t.parse().is_ok_and(|t: u64| now.saturating_sub(t) < 60))
        .collect();
    if recent.len() >= MAX_OPENS {
        bail!("more than {MAX_OPENS} URLs in a minute");
    }
    let kept: String = recent.iter().map(|t| format!("{t}\n")).collect();
    f.set_len(0)?;
    writeln!(f, "{kept}{now}")?;
    Ok(())
}

/// How long an opener has to fail before its URL counts as opened.
const OPEN_GRACE: Duration = Duration::from_secs(2);

/// Starts an opener: an exit within `grace` decides; one still running after it is left to run.
/// `xdg-open` can run the browser itself in the foreground, so it is never killed.
fn launch(program: &str, args: &[&str], grace: Duration) -> Result<()> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("running {program}"))?;
    if let Some(status) = wait_until(&mut child, Instant::now() + grace)? {
        if !status.success() {
            bail!("{program} failed ({status})");
        }
        return Ok(());
    }
    // Reaped when it exits, so it leaves no zombie.
    thread::spawn(move || child.wait());
    Ok(())
}

/// The user's clipboard through the host's own commands (or `SMOLBENTO_COPY_CMD`). Text can be
/// written to it; reading it, and other types, aren't supported yet.
struct HostTools(Option<String>);

impl Store for HostTools {
    fn types(&self) -> Result<Vec<&'static str>> {
        Ok(Vec::new())
    }

    fn read(&self, _: &str) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn write(&self, ty: &str, data: &[u8]) -> Result<()> {
        if ty != clipboard::TEXT {
            bail!("only text can be copied to this host's clipboard");
        }
        copy_text(self.0.as_deref(), data)
    }
}

/// `pbcopy` on macOS; on Linux the first of `wl-copy`, `xclip`, `xsel` that works.
fn copy_text(cmd: Option<&str>, text: &[u8]) -> Result<()> {
    let candidates: &[(&str, &[&str])] = match cmd {
        Some(c) => &[(c, &[])],
        None if cfg!(target_os = "macos") => &[("pbcopy", &[])],
        None => &[
            ("wl-copy", &[]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["-b", "-i"]),
        ],
    };
    let mut last = None;
    for (program, args) in candidates {
        match run(program, args, text, CMD_TIMEOUT) {
            Ok(()) => return Ok(()),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no clipboard command")))
}

/// How long a copier may run: requests are handled one at a time.
const CMD_TIMEOUT: Duration = Duration::from_secs(10);

/// Runs a host command with nothing reaching the attached terminal, killing it after `timeout`;
/// `input` goes to its stdin.
fn run(program: &str, args: &[&str], input: &[u8], timeout: Duration) -> Result<()> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("running {program}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        // Its own thread: a command that never reads mustn't block us past the timeout. It ends
        // when the command does (the pipe breaks).
        let input = input.to_vec();
        thread::spawn(move || stdin.write_all(&input));
    }
    let Some(status) = wait_until(&mut child, Instant::now() + timeout)? else {
        let _ = child.kill();
        let _ = child.wait();
        bail!("{program} didn't finish within {}s", timeout.as_secs());
    };
    if !status.success() {
        bail!("{program} failed ({status})");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    fn env(vars: &[(&str, &str)]) -> BTreeMap<String, String> {
        vars.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn no_display_over_ssh_unless_linux_forwards_one() {
        let ssh = ("SSH_CONNECTION", "10.0.0.1 22 10.0.0.2 22");
        for linux in [true, false] {
            assert!(has_display(&env(&[]), linux));
            assert!(has_display(&env(&[("DISPLAY", ":0")]), linux));
            assert!(!has_display(&env(&[ssh]), linux));
            assert!(has_display(&env(&[("SSH_CONNECTION", "")]), linux));
        }
        assert!(has_display(&env(&[ssh, ("DISPLAY", "localhost:10")]), true));
        assert!(has_display(
            &env(&[ssh, ("WAYLAND_DISPLAY", "wayland-0")]),
            true
        ));
        assert!(!has_display(&env(&[ssh, ("DISPLAY", "")]), true));
        // macOS opens a browser on the Mac's own screen, which an SSH user isn't at.
        assert!(!has_display(&env(&[ssh, ("DISPLAY", ":0")]), false));
    }

    /// A script that records its argv and stdin under `dir`, exiting with `code`.
    fn recorder(dir: &Path, code: i32) -> PathBuf {
        let script = dir.join("cmd");
        let out = dir.join("out");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}.args'\ncat > '{}.stdin'\nexit {code}\n",
                out.display(),
                out.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        script
    }

    fn sandbox() -> Sandbox {
        Sandbox {
            meta: Default::default(),
            machine: "sbx-test".into(),
            state: crate::smolvm::MachineState::Running,
            ports: Vec::new(),
            image: None,
            open: false,
        }
    }

    /// tck: open-url@1/revoked (settings are read again for each request)
    #[test]
    fn urls_open_for_kits_that_asked_or_with_browser_always() {
        for (asked, vars, want) in [
            (false, vec![], false),
            (true, vec![], true),
            (false, vec![("SMOLBENTO_BROWSER_ALWAYS", "true")], true),
            (true, vec![("SMOLBENTO_BROWSER_ENABLED", "false")], false),
            (
                false,
                vec![
                    ("SMOLBENTO_BROWSER_ENABLED", "false"),
                    ("SMOLBENTO_BROWSER_ALWAYS", "true"),
                ],
                false,
            ),
        ] {
            let t = crate::testutil::test_env(&vars);
            let mut sb = sandbox();
            sb.meta.rec.open_url = asked;
            let got = Allowed::new(&t.ctx.settings, &sb).unwrap().browser;
            assert_eq!(got, want, "{asked} {vars:?}");
        }
    }

    /// tck: open-url@1/bounded-requests
    #[test]
    fn a_sandbox_opens_a_limited_number_of_urls_a_minute() {
        let dir = tempfile::tempdir().unwrap();
        let file = opens_file(&dir.path().join("s.sock"));
        for _ in 0..MAX_OPENS {
            admit(&file, 1000).unwrap();
        }
        assert!(admit(&file, 1059).is_err());
        admit(&file, 1060).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "1060\n");
    }

    fn test_handlers(vars: &[(&str, &str)], browser: bool, dir: &Path) -> Handlers {
        let allowed = Allowed {
            browser,
            clipboard: Grant::default(),
        };
        let smolvm = crate::smolvm::locate::SmolvmCmd {
            bin: "/nonexistent/smolvm".into(),
            env: Vec::new(),
            managed: false,
            home: "/nonexistent".into(),
        };
        handlers(
            &env(vars),
            allowed,
            &smolvm,
            &sandbox(),
            &dir.join("s.sock"),
            None,
        )
    }

    fn read(dir: &Path, what: &str) -> String {
        std::fs::read_to_string(dir.join(format!("out.{what}"))).unwrap()
    }

    #[test]
    fn the_overrides_get_the_url_and_the_text() {
        let dir = tempfile::tempdir().unwrap();
        let cmd = recorder(dir.path(), 0).display().to_string();
        let h = test_handlers(&[(OPEN_CMD, &cmd), (COPY_CMD, &cmd)], true, dir.path());
        (h.open)("https://example.com/?a=b c").unwrap();
        assert_eq!(read(dir.path(), "args"), "https://example.com/?a=b c\n");
        assert_eq!(read(dir.path(), "stdin"), "");
        h.clipboard.write(clipboard::TEXT, b"two\nlines\n").unwrap();
        assert_eq!(read(dir.path(), "args"), "\n");
        assert_eq!(read(dir.path(), "stdin"), "two\nlines\n");
    }

    #[test]
    fn a_failing_or_missing_command_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let cmd = recorder(dir.path(), 3).display().to_string();
        let h = test_handlers(&[(OPEN_CMD, &cmd), (COPY_CMD, &cmd)], true, dir.path());
        assert!((h.open)("https://x").is_err());
        assert!(h.clipboard.write(clipboard::TEXT, b"x").is_err());
        let missing = dir.path().join("missing").display().to_string();
        let h = test_handlers(
            &[(OPEN_CMD, &missing), (COPY_CMD, &missing)],
            true,
            dir.path(),
        );
        let err = (h.open)("https://x").unwrap_err();
        assert!(format!("{err:#}").contains("running"), "{err:#}");
        assert!(h.clipboard.write(clipboard::TEXT, b"x").is_err());
    }

    #[test]
    fn a_hung_command_is_killed_at_the_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("hang");
        // Never reads its stdin and never exits on its own.
        std::fs::write(&script, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let program = script.display().to_string();
        let started = Instant::now();
        let big = vec![b'x'; 1 << 20];
        let err = run(&program, &[], &big, Duration::from_millis(300)).unwrap_err();
        assert!(err.to_string().contains("didn't finish"), "{err:#}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn an_opener_still_running_after_the_grace_is_left_running() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("browser");
        let pid_file = dir.path().join("pid");
        // A browser in the foreground: never exits on its own.
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho $$ > '{}'\nexec sleep 30\n",
                pid_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let program = script.display().to_string();
        let started = Instant::now();
        launch(&program, &["https://x"], Duration::from_millis(300)).unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        // The shell may not have started within the grace on a busy machine: wait for its pid
        // rather than assume it is written by now.
        let waited = Instant::now();
        let pid = loop {
            match std::fs::read_to_string(&pid_file) {
                Ok(p) if p.ends_with('\n') => break p.trim().to_string(),
                _ if waited.elapsed() > Duration::from_secs(20) => panic!("the opener never ran"),
                _ => thread::sleep(Duration::from_millis(20)),
            }
        };
        let alive = || {
            Command::new("kill")
                .args(["-0", &pid])
                .status()
                .unwrap()
                .success()
        };
        thread::sleep(Duration::from_millis(200));
        assert!(alive(), "the opener was killed");
        Command::new("kill").arg(&pid).status().unwrap();
    }

    #[test]
    fn an_opener_that_fails_early_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let cmd = recorder(dir.path(), 1).display().to_string();
        let started = Instant::now();
        assert!(launch(&cmd, &["https://x"], OPEN_GRACE).is_err());
        assert!(started.elapsed() < OPEN_GRACE, "{:?}", started.elapsed());
        let ok = recorder(dir.path(), 0).display().to_string();
        assert!(launch(&ok, &["https://x"], OPEN_GRACE).is_ok());
    }
}

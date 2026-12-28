//! Everything that runs the `smolvm` binary. No other module spawns smolvm.

mod client;
mod error;
#[cfg(test)]
pub mod fake;
pub mod install;
pub mod locate;
mod network;
pub mod pin;
mod pull;
mod spawn;
mod types;

pub use client::{CreateSpec, Credential, ExecSpec, Mount, PortMap, Smolvm};
pub use error::SmolvmError;
pub use network::{AllowList, LOOPBACK, NO_HOST, NetworkSpec};
pub use pull::{PullProgress, pull_progress};
pub use spawn::{Proc, ProcCtl, ProcessSpawner, Pty};
pub use types::{EgressEvent, Machine, MachineState, PublishedPort};

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};

/// Captured result of one smolvm invocation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Runs smolvm. The production implementation spawns the binary; tests use [`fake::FakeRunner`].
pub trait Runner {
    /// Runs smolvm with `--error-format json` and captures its output.
    fn run(&self, args: &[String]) -> Result<Output>;
    /// Like `run`, with extra environment variables for the smolvm process only (secret values
    /// for `machine start`), and inherited variables to remove first (credentials without a value
    /// must not fall back to the host shell's).
    fn run_with_env(
        &self,
        args: &[String],
        env: &[(String, String)],
        remove: &[String],
    ) -> Result<Output>;
    /// Like `run_with_env`, calling `on_line` with each piece of stderr (split on `\r` and `\n`)
    /// as smolvm writes it, for progress. The returned `Output` still holds all of stderr.
    fn run_streaming(
        &self,
        args: &[String],
        env: &[(String, String)],
        remove: &[String],
        on_line: &mut dyn FnMut(&str),
    ) -> Result<Output>;
    /// Runs smolvm attached to this terminal (stdio inherited) and returns its exit code.
    /// Used for `exec`, so raw mode, resizes and colour pass straight through.
    fn interactive(&self, args: &[String]) -> Result<i32>;
    /// A spawner of smolvm processes with piped or pty stdio (the SSH server's), if this runner
    /// can start them.
    fn spawner(&self) -> Result<Option<ProcessSpawner>>;
}

/// Spawns the real smolvm binary.
pub struct ProcessRunner {
    bin: PathBuf,
    debug: bool,
    /// Set on every smolvm process, before each call's own `env`.
    env: Vec<(String, String)>,
    /// Checked before the first smolvm process (`bento`'s runner always has one).
    ready: Option<locate::Ready>,
}

/// A `-D` line: the call as `bento smolvm …` (runs the same smolvm on the same state), with what
/// `shown` leaves out.
fn trace_line(args: &[String]) -> String {
    format!("+ bento smolvm {}", shown(args))
}

/// A smolvm call as `-D` and `SMOLBENTO_LOG` show it: smolvm's own arguments shell-quoted, but `-e`
/// values and anything over 64 bytes (scripts, label JSON) left out; after `--` only the program
/// and a count, as a guest command's arguments can be tokens. Secret values reach smolvm in its
/// env, which is never shown.
fn shown(args: &[String]) -> String {
    let quoted = crate::util::shell_word;
    let end = args.iter().position(|a| a == "--").unwrap_or(args.len());
    let mut words: Vec<String> = args[..end]
        .iter()
        .enumerate()
        .map(|(i, a)| match a.split_once('=') {
            Some((k, _)) if i > 0 && args[i - 1] == "-e" => format!("{}=…", quoted(k)),
            _ if a.len() > 64 => format!("…({} bytes)", a.len()),
            _ => quoted(a),
        })
        .collect();
    if let Some(guest) = args.get(end + 1..) {
        words.push("--".into());
        if let Some((program, rest)) = guest.split_first() {
            words.push(quoted(program));
            if !rest.is_empty() {
                words.push(format!("(+{} args)", rest.len()));
            }
        }
    }
    words.join(" ")
}

impl ProcessRunner {
    pub fn new(bin: impl Into<PathBuf>) -> Self {
        Self {
            bin: bin.into(),
            debug: false,
            env: Vec::new(),
            ready: None,
        }
    }

    /// Checks `ready` (not root, the home fits, the pinned smolvm downloaded) before the first
    /// smolvm process.
    pub fn ready(mut self, ready: locate::Ready) -> Self {
        self.ready = Some(ready);
        self
    }

    /// A runner for `cmd`: its smolvm, with its env on every process.
    pub fn for_cmd(cmd: &locate::SmolvmCmd) -> Self {
        cmd.env
            .iter()
            .fold(Self::new(&cmd.bin), |r, (k, v)| r.env(k, v.clone()))
    }

    /// Sets `name` on every smolvm process this runner starts.
    pub fn env(mut self, name: &str, value: impl Into<String>) -> Self {
        self.env.push((name.to_string(), value.into()));
        self
    }

    /// Print each smolvm command line to stderr.
    pub fn debug(mut self, on: bool) -> Self {
        self.debug = on;
        self
    }

    /// Every smolvm call starts here: its `-D` line, and its span (for `SMOLBENTO_LOG`), entered
    /// until the caller drops it. The caller records `code`.
    fn trace(&self, args: &[String]) -> tracing::span::EnteredSpan {
        if self.debug {
            // Not `eprintln!`: after a hang-up stderr is gone, and the calls that stop or remove
            // the sandbox still have to run.
            let _ = writeln!(std::io::stderr(), "{}", trace_line(args));
        }
        tracing::info_span!("smolvm", cmd = %shown(args), code = tracing::field::Empty).entered()
    }

    /// Every smolvm process starts here: once `ready` holds, smolvm with the runner's env.
    fn base(&self) -> Result<Command> {
        if let Some(ready) = &self.ready {
            ready.check()?;
        }
        let mut cmd = Command::new(&self.bin);
        cmd.envs(self.env.iter().map(|(k, v)| (k, v)));
        Ok(cmd)
    }

    /// `smolvm --error-format json ARGS` with stdin closed: the runner's env, then `remove` unset
    /// (it can unset the runner's own), then the call's `env` set.
    fn command(
        &self,
        args: &[String],
        env: &[(String, String)],
        remove: &[String],
    ) -> Result<Command> {
        let mut cmd = self.base()?;
        // smolvm gives a machine a screen when these are in its environment, which is ours:
        // only a call that sets them does (a `display@1` grant), never the user's own shell
        // (tck: display@1/display-access).
        for name in ["SMOLVM_DISPLAY", "SMOLVM_VNC"] {
            cmd.env_remove(name);
        }
        for name in remove {
            cmd.env_remove(name);
        }
        cmd.arg("--error-format")
            .arg("json")
            .args(args)
            .envs(env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::null());
        Ok(cmd)
    }

    /// Like `run`, for output an untrusted guest controls (the login relay's replay): smolvm is
    /// killed after `timeout`, and an error once stdout passes `cap` bytes. Stderr is dropped.
    pub fn run_bounded(&self, args: &[String], timeout: Duration, cap: usize) -> Result<Output> {
        let span = self.trace(args);
        let until = Instant::now() + timeout;
        let mut child = self
            .command(args, &[], &[])?
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| self.spawn_error())?;
        let mut pipe = child.stdout.take().context("smolvm stdout")?;
        let (tx, rx) = std::sync::mpsc::channel();
        // Its own thread, so the timeout holds while smolvm writes nothing.
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let read = (&mut pipe).take(cap as u64 + 1).read_to_end(&mut buf);
            let _ = tx.send(read.map(|_| buf));
        });
        let out = match rx.recv_timeout(timeout) {
            Ok(Ok(buf)) if buf.len() > cap => Err(anyhow!("smolvm wrote more than {cap} bytes")),
            Ok(Ok(buf)) => wait_until(&mut child, until).map(|status| Output {
                code: exit_code(status),
                stdout: String::from_utf8_lossy(&buf).into_owned(),
                stderr: String::new(),
            }),
            Ok(Err(e)) => Err(anyhow!(e).context("reading smolvm's output")),
            Err(_) => Err(anyhow!(
                "smolvm didn't finish within {}s",
                timeout.as_secs()
            )),
        };
        if out.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Ok(o) = &out {
            span.record("code", o.code);
        }
        out
    }

    fn spawn_error(&self) -> String {
        format!(
            "could not run {}; unset smolvm.path to use the smolvm smolbento downloads, or point it at an installed smolvm",
            self.bin.display()
        )
    }
}

impl Runner for ProcessRunner {
    fn run(&self, args: &[String]) -> Result<Output> {
        self.run_with_env(args, &[], &[])
    }

    fn run_with_env(
        &self,
        args: &[String],
        env: &[(String, String)],
        remove: &[String],
    ) -> Result<Output> {
        self.run_streaming(args, env, remove, &mut |_| {})
    }

    fn run_streaming(
        &self,
        args: &[String],
        env: &[(String, String)],
        remove: &[String],
        on_line: &mut dyn FnMut(&str),
    ) -> Result<Output> {
        let span = self.trace(args);
        let mut child = self
            .command(args, env, remove)?
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| self.spawn_error())?;
        let mut stdout_pipe = child.stdout.take().context("smolvm stdout")?;
        let mut stderr_pipe = child.stderr.take().context("smolvm stderr")?;
        // A scoped thread drains stdout while this thread reads stderr as it arrives, so smolvm
        // never blocks on a full stdout pipe while we wait for stderr (or the other way round).
        let (stdout, stderr) = std::thread::scope(|s| {
            let stdout = s.spawn(move || {
                let mut buf = Vec::new();
                stdout_pipe.read_to_end(&mut buf).map(|_| buf)
            });
            let stderr = read_pieces(&mut stderr_pipe, on_line);
            let stdout = stdout
                .join()
                .unwrap_or_else(|_| Err(std::io::Error::other("stdout reader panicked")));
            (stdout, stderr)
        });
        let status = child.wait().context("waiting for smolvm")?;
        span.record("code", exit_code(status));
        Ok(Output {
            code: exit_code(status),
            stdout: String::from_utf8_lossy(&stdout.context("reading smolvm stdout")?).into_owned(),
            stderr: String::from_utf8_lossy(&stderr.context("reading smolvm stderr")?).into_owned(),
        })
    }

    fn spawner(&self) -> Result<Option<ProcessSpawner>> {
        // Its processes skip `base`: they need `ready` all the same.
        if let Some(ready) = &self.ready {
            ready.check()?;
        }
        Ok(Some(ProcessSpawner {
            bin: self.bin.clone(),
            env: self.env.clone(),
        }))
    }

    fn interactive(&self, args: &[String]) -> Result<i32> {
        let span = self.trace(args);
        let mut command = self.base()?;
        command.args(args);
        // A hang-up or `kill` ends the child, not us: we return when it exits. Set before the spawn: an exec
        // resets a handled signal to its default, but would keep one a caller ignores (`cli::run`).
        let _ended = pass_on_end();
        let mut child = command.spawn().with_context(|| self.spawn_error())?;
        SESSION.store(child.id() as i32, Ordering::Relaxed);
        // Set after the spawn, so the child keeps the default. From here Ctrl-C belongs to it.
        let _guard = IgnoreSignals::new(&[libc::SIGINT]);
        let status = child.wait();
        SESSION.store(0, Ordering::Relaxed);
        let status = status.context("waiting for smolvm")?;
        span.record("code", exit_code(status));
        Ok(exit_code(status))
    }
}

/// Reads `r` to the end, calling `on_line` with each non-empty piece between `\r`s and `\n`s
/// as soon as it ends, and with the unterminated rest at the end. smolvm leaves its latest pull
/// progress unterminated until the next update, so a rest ending in `%` or `...` is passed on as
/// soon as it's read (once: not again when its terminator arrives). Returns everything read.
fn read_pieces(r: &mut impl Read, on_line: &mut dyn FnMut(&str)) -> std::io::Result<Vec<u8>> {
    let mut all = Vec::new();
    let mut start = 0;
    // Where the current piece ended when it was passed on early, if it was.
    let mut sent_to = None;
    let mut buf = [0u8; 4096];
    let mut emit = |piece: &[u8]| {
        if !piece.is_empty() {
            on_line(&String::from_utf8_lossy(piece));
        }
    };
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        all.extend_from_slice(&buf[..n]);
        while let Some(i) = all[start..].iter().position(|b| matches!(b, b'\r' | b'\n')) {
            if sent_to != Some(start + i) {
                emit(&all[start..start + i]);
            }
            start += i + 1;
            sent_to = None;
        }
        let rest = &all[start..];
        if (rest.ends_with(b"%") || rest.ends_with(b"...")) && sent_to != Some(all.len()) {
            emit(rest);
            sent_to = Some(all.len());
        }
    }
    if sent_to != Some(all.len()) {
        emit(&all[start..]);
    }
    Ok(all)
}

/// Waits for `child` to exit, until `until`.
fn wait_until(child: &mut Child, until: Instant) -> Result<ExitStatus> {
    crate::util::wait_until(child, until)?.context("smolvm didn't exit in time")
}

fn exit_code(status: ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

/// Ignores the given signals in this process until dropped, when their previous handling is
/// restored.
pub(crate) struct IgnoreSignals(Vec<(libc::c_int, libc::sighandler_t)>);

impl IgnoreSignals {
    pub(crate) fn new(signals: &[libc::c_int]) -> Self {
        Self(
            signals
                .iter()
                // SAFETY: swaps a signal's disposition; Drop restores the previous one.
                .map(|&sig| (sig, unsafe { libc::signal(sig, libc::SIG_IGN) }))
                .collect(),
        )
    }
}

impl Drop for IgnoreSignals {
    fn drop(&mut self) {
        for &(sig, previous) in &self.0 {
            // SAFETY: restores the disposition saved when it was ignored.
            unsafe { libc::signal(sig, previous) };
        }
    }
}

/// The process of the running `interactive` call, 0 without one.
static SESSION: AtomicI32 = AtomicI32::new(0);

/// Passes a hang-up and a termination on to `SESSION` until dropped: `kill PID` reaches only us.
/// So does macOS's hang-up, which goes to the terminal's first process, when a terminal or tmux
/// starts `bento run` without a shell.
fn pass_on_end() -> IgnoreSignals {
    extern "C" fn pass_on(sig: libc::c_int) {
        let pid = SESSION.load(Ordering::Relaxed);
        if pid > 0 {
            // SAFETY: `kill` is async-signal-safe.
            unsafe { libc::kill(pid, sig) };
        }
    }
    let handler = pass_on as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: the handler only calls async-signal-safe functions; Drop restores the previous one.
    let set = |sig| (sig, unsafe { libc::signal(sig, handler) });
    IgnoreSignals([libc::SIGHUP, libc::SIGTERM].map(set).to_vec())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// One only we get ends the session, also when the caller ignores it (`cli::run`).
    #[test]
    fn a_hangup_and_a_kill_are_passed_on_to_the_session() {
        let dir = tempfile::tempdir().unwrap();
        let _ignored = IgnoreSignals::new(&[libc::SIGHUP]);
        for (name, sig) in [("HUP", libc::SIGHUP), ("TERM", libc::SIGTERM)] {
            let vm = script(
                dir.path(),
                &format!("sleep 0.3; kill -{name} $PPID; exec sleep 20"),
            );
            assert_eq!(vm.interactive(&[]).unwrap(), 128 + sig);
        }
    }

    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn ignored_signals_are_survived_and_then_restored() {
        let guard = IgnoreSignals::new(&[libc::SIGINT, libc::SIGHUP]);
        for sig in [libc::SIGINT, libc::SIGHUP] {
            // SAFETY: raises a signal this process is set to ignore; unignored, it would end it.
            unsafe { libc::raise(sig) };
        }
        drop(guard);
        // SAFETY: reads the disposition back by setting the default, which it should be.
        let restored = unsafe { libc::signal(libc::SIGHUP, libc::SIG_DFL) };
        assert_eq!(restored, libc::SIG_DFL);
    }

    /// A stand-in for smolvm that prints `$HOME|$PROBE`, with `unset` for missing variables.
    fn probe(dir: &std::path::Path) -> ProcessRunner {
        let script = dir.join("fake-smolvm");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf '%s|%s' \"${HOME-unset}\" \"${PROBE-unset}\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        ProcessRunner::new(script)
    }

    /// A stand-in for smolvm running `body` as a shell script.
    fn script(dir: &std::path::Path, body: &str) -> ProcessRunner {
        let script = dir.join("fake-smolvm");
        std::fs::write(&script, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        ProcessRunner::new(script)
    }

    fn pair(k: &str, v: &str) -> (String, String) {
        (k.to_string(), v.to_string())
    }

    /// No smolvm process starts until the runner's `ready` holds: here, never, as root.
    #[test]
    fn a_runner_starts_smolvm_only_when_ready() {
        let dir = tempfile::tempdir().unwrap();
        let ran = dir.path().join("ran");
        let cmd = locate::SmolvmCmd {
            bin: dir.path().join("fake-smolvm"),
            env: Vec::new(),
            managed: false,
            home: dir.path().into(),
        };
        let r = script(dir.path(), &format!("touch '{}'", ran.display())).ready(
            locate::Ready::new(&cmd, 0, &std::collections::BTreeMap::new()),
        );
        let args = ["ls".to_string()];
        for err in [
            r.run(&args).unwrap_err(),
            r.run_streaming(&args, &[], &[], &mut |_| {}).unwrap_err(),
            r.interactive(&args).unwrap_err(),
            r.spawner().err().expect("root spawner fails"),
        ] {
            assert!(err.to_string().contains("don't run bento as root"), "{err}");
        }
        assert!(!ran.exists(), "smolvm ran");
    }

    #[test]
    fn debug_lines_are_pasteable() {
        let args = ["machine".to_string(), "ls".into(), "--json".into()];
        assert_eq!(trace_line(&args), "+ bento smolvm machine ls --json");
        let args = ["exec".to_string(), "sh -c 'x'".into(), "a=b/c:1".into()];
        assert_eq!(
            trace_line(&args),
            r#"+ bento smolvm exec 'sh -c '\''x'\''' a=b/c:1"#
        );
    }

    #[test]
    fn debug_lines_hide_env_values_long_arguments_and_the_guest_commands_arguments() {
        let args = [
            "machine",
            "exec",
            "-n",
            "m",
            "-e",
            "TOKEN=ghp_x",
            "--label",
            &"x".repeat(65),
            "--",
            "gh",
            "auth",
            "login",
            "--with-token",
            "ghp_y",
        ]
        .map(String::from);
        assert_eq!(
            trace_line(&args),
            "+ bento smolvm machine exec -n m -e TOKEN=… --label …(65 bytes) -- gh (+4 args)"
        );
        let bare = ["exec".to_string(), "--".into()];
        assert_eq!(trace_line(&bare), "+ bento smolvm exec --");
    }

    #[test]
    fn the_runners_env_reaches_smolvm_and_a_call_can_remove_it() {
        let dir = tempfile::tempdir().unwrap();
        let runner = script(dir.path(), "printf '%s' \"${SMOLVM_DATA_DIR-unset}\"")
            .env("SMOLVM_DATA_DIR", "/h/.smolbento");
        assert_eq!(runner.run(&[]).unwrap().stdout, "/h/.smolbento");
        let names = ["SMOLVM_DATA_DIR".to_string()];
        assert_eq!(
            runner.run_with_env(&[], &[], &names).unwrap().stdout,
            "unset"
        );
        // A call's own env still wins over a removal.
        let mine = [pair("SMOLVM_DATA_DIR", "/other")];
        assert_eq!(
            runner.run_with_env(&[], &mine, &names).unwrap().stdout,
            "/other"
        );
    }

    #[test]
    fn run_bounded_captures_stdout_and_the_exit_code() {
        let dir = tempfile::tempdir().unwrap();
        let r = script(
            dir.path(),
            "printf 'HTTP/1.1 200 OK'; echo oops >&2; exit 3",
        );
        let out = r.run_bounded(&[], Duration::from_secs(5), 1 << 20).unwrap();
        assert_eq!(
            out,
            Output {
                code: 3,
                stdout: "HTTP/1.1 200 OK".into(),
                stderr: String::new(),
            }
        );
    }

    #[test]
    fn run_bounded_kills_a_hung_smolvm() {
        let dir = tempfile::tempdir().unwrap();
        let r = script(dir.path(), "exec sleep 30");
        let started = Instant::now();
        let err = r
            .run_bounded(&[], Duration::from_millis(300), 1 << 20)
            .unwrap_err();
        assert!(err.to_string().contains("didn't finish"), "{err:#}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn run_bounded_refuses_output_over_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        // Endless output: refused at the cap, not after the timeout.
        let r = script(dir.path(), "exec yes");
        let started = Instant::now();
        let err = r
            .run_bounded(&[], Duration::from_secs(10), 1000)
            .unwrap_err();
        assert!(err.to_string().contains("more than 1000 bytes"), "{err:#}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        // Exactly the cap is fine.
        let r = script(dir.path(), "head -c 1000 /dev/zero | tr '\\0' x");
        let out = r.run_bounded(&[], Duration::from_secs(5), 1000).unwrap();
        assert_eq!(out.stdout.len(), 1000);
    }

    #[test]
    fn remove_drops_inherited_variables_and_env_wins_over_remove() {
        let dir = tempfile::tempdir().unwrap();
        let runner = probe(dir.path());
        let inherited = std::env::var("HOME").unwrap();
        let run = |env: &[(String, String)], remove: &[&str]| {
            let remove: Vec<String> = remove.iter().map(|s| s.to_string()).collect();
            runner.run_with_env(&[], env, &remove).unwrap().stdout
        };
        assert_eq!(run(&[], &[]), format!("{inherited}|unset"));
        // HOME is set in this process; removing it leaves the child without one.
        assert_eq!(run(&[], &["HOME"]), "unset|unset");
        // A name in both lists gets the given value: removals happen before `env` is applied.
        assert_eq!(
            run(&[pair("HOME", "/x"), pair("PROBE", "p")], &["HOME"]),
            "/x|p"
        );
        // `env` is for the child only.
        assert_eq!(std::env::var("PROBE").ok(), None);
    }

    #[test]
    fn streaming_splits_stderr_on_cr_and_lf_and_keeps_everything() {
        let dir = tempfile::tempdir().unwrap();
        let runner = script(
            dir.path(),
            r"printf 'out'; printf 'a...\ra... 5%%\ra... 9%%\r\nnext\n\ntail' >&2; exit 3",
        );
        let mut lines = Vec::new();
        let out = runner
            .run_streaming(&[], &[], &[], &mut |l| lines.push(l.to_string()))
            .unwrap();
        assert_eq!(lines, ["a...", "a... 5%", "a... 9%", "next", "tail"]);
        assert_eq!(out.code, 3);
        assert_eq!(out.stdout, "out");
        assert_eq!(out.stderr, "a...\ra... 5%\ra... 9%\r\nnext\n\ntail");
    }

    #[test]
    fn streaming_drains_a_full_stdout_pipe_while_reading_stderr() {
        let dir = tempfile::tempdir().unwrap();
        // More than a pipe buffer on stdout before anything on stderr.
        let runner = script(
            dir.path(),
            "head -c 300000 /dev/zero | tr '\\0' x; echo done >&2",
        );
        let mut lines = Vec::new();
        let out = runner
            .run_streaming(&[], &[], &[], &mut |l| lines.push(l.to_string()))
            .unwrap();
        assert_eq!(out.stdout.len(), 300000);
        assert_eq!(lines, ["done"]);
    }

    #[test]
    fn streaming_passes_env_and_removals_like_run_with_env() {
        let dir = tempfile::tempdir().unwrap();
        let runner = probe(dir.path());
        let out = runner
            .run_streaming(&[], &[pair("PROBE", "p")], &["HOME".into()], &mut |_| {})
            .unwrap();
        assert_eq!(out.stdout, "unset|p");
    }

    #[test]
    fn runner_env_reaches_every_call_and_a_calls_env_wins() {
        let dir = tempfile::tempdir().unwrap();
        let runner = probe(dir.path()).env("PROBE", "all");
        assert!(runner.run(&[]).unwrap().stdout.ends_with("|all"));
        let out = runner.run_with_env(&[], &[pair("PROBE", "mine")], &[]);
        assert!(out.unwrap().stdout.ends_with("|mine"));
    }

    /// tck: display@1/display-access
    #[test]
    fn only_a_call_that_asks_gives_smolvm_a_display() {
        let dir = tempfile::tempdir().unwrap();
        // As inherited from the user's shell.
        let runner = script(
            dir.path(),
            "printf %s \"${SMOLVM_DISPLAY-unset}|${SMOLVM_VNC-unset}\"",
        )
        .env("SMOLVM_DISPLAY", "800x600")
        .env("SMOLVM_VNC", "5900");
        assert_eq!(runner.run(&[]).unwrap().stdout, "unset|unset");
        let asked = [
            pair("SMOLVM_DISPLAY", "1280x800"),
            pair("SMOLVM_VNC", "127.0.0.1:1"),
        ];
        let out = runner.run_with_env(&[], &asked, &[]).unwrap();
        assert_eq!(out.stdout, "1280x800|127.0.0.1:1");
    }

    /// Hands out `chunks` one read at a time, logging each read next to the lines it produced.
    struct Chunks<'a> {
        chunks: std::collections::VecDeque<&'static str>,
        log: &'a std::cell::RefCell<Vec<String>>,
    }

    impl Read for Chunks<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.log.borrow_mut().push("<read>".into());
            let Some(chunk) = self.chunks.pop_front() else {
                return Ok(0);
            };
            buf[..chunk.len()].copy_from_slice(chunk.as_bytes());
            Ok(chunk.len())
        }
    }

    #[test]
    fn unterminated_progress_is_passed_on_when_read_and_only_once() {
        let log = std::cell::RefCell::new(Vec::new());
        let mut r = Chunks {
            chunks: [
                "Pulling a...",
                "\rPulling a... [=> ] 5%",
                "\rPulling a... [==] 100% — syncing...",
                "\rPulling a... done.\nwarn: x",
            ]
            .into(),
            log: &log,
        };
        let all = read_pieces(&mut r, &mut |l| log.borrow_mut().push(l.to_string())).unwrap();
        assert_eq!(
            log.take(),
            [
                "<read>",
                "Pulling a...",
                "<read>",
                "Pulling a... [=> ] 5%",
                "<read>",
                "Pulling a... [==] 100% — syncing...",
                "<read>",
                "Pulling a... done.",
                "<read>",
                "warn: x",
            ]
        );
        assert!(all.ends_with(b"done.\nwarn: x"));
    }
}

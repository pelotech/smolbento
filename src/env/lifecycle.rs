//! Running an environment's lifecycle commands on the host, as sbx does.
//!
//! They run with the user's privileges and bento's own environment plus the `SBX_*` variables. They
//! get neither the file's `env` values nor any secret.

use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use super::file::HostCommand;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Initialize,
    PostCreate,
    PreRemove,
}

impl Phase {
    /// The name in the file, in errors and in `SBX_LIFECYCLE_PHASE`.
    pub fn name(self) -> &'static str {
        match self {
            Phase::Initialize => "initialize",
            Phase::PostCreate => "postCreate",
            Phase::PreRemove => "preRemove",
        }
    }

    fn heading(self) -> &'static str {
        match self {
            Phase::Initialize => "HOST INITIALIZE",
            Phase::PostCreate => "HOST POST-CREATE",
            Phase::PreRemove => "HOST PRE-REMOVE",
        }
    }
}

/// What the commands learn about the environment.
#[derive(Debug, Clone)]
pub struct Vars {
    pub files: Vec<PathBuf>,
    pub project_dir: PathBuf,
    pub sandbox: String,
    pub agent: String,
    /// The primary workspace; `None` for a mountless sandbox.
    pub workspace: Option<String>,
}

impl Vars {
    fn env(&self, phase: Phase) -> Vec<(&'static str, String)> {
        let files: Vec<String> = self.files.iter().map(|f| f.display().to_string()).collect();
        let mut env = vec![
            ("SBX_LIFECYCLE_PHASE", phase.name().to_string()),
            ("SBX_ENV_FILE", files.first().cloned().unwrap_or_default()),
            ("SBX_ENV_FILES", files.join(":")),
            ("SBX_ENV_DIR", self.project_dir.display().to_string()),
            ("SBX_SANDBOX_NAME", self.sandbox.clone()),
            ("SBX_AGENT", self.agent.clone()),
        ];
        if let Some(w) = &self.workspace {
            env.push(("SBX_WORKSPACE", w.clone()));
        }
        env
    }
}

/// Runs `commands` in order under the phase's heading, stopping at the first that fails or times
/// out. Prints nothing when there are none. `terminal` picks sbx's layout for a terminal.
pub fn run(
    mut out: impl Write,
    terminal: bool,
    phase: Phase,
    commands: &[HostCommand],
    vars: &Vars,
) -> Result<()> {
    if commands.is_empty() {
        return Ok(());
    }
    // sbx indents the whole block by two more on a terminal.
    let pad = if terminal { "  " } else { "" };
    writeln!(out, "\n{pad}{}", phase.heading())?;
    for (i, c) in commands.iter().enumerate() {
        let label = match &c.name {
            Some(name) => format!("{} ({name})", c.command),
            None => c.command.clone(),
        };
        let running = if terminal { " — running…" } else { "" };
        writeln!(out, "{pad}  ○ {label}{running}")?;
        out.flush()?;
        let started = Instant::now();
        let result = run_one(&mut out, terminal, phase, c, vars);
        let took = if terminal {
            String::new()
        } else {
            format!(" ({}s)", started.elapsed().as_secs())
        };
        let mark = if result.is_ok() { '✓' } else { '✗' };
        writeln!(out, "{pad}  {mark} {label}{took}")?;
        if let Err(e) = result {
            bail!("{}[{i}] ({}): {e:#}", phase.name(), c.command);
        }
    }
    Ok(())
}

/// How long a command's background children get to let go of its output once it has exited
/// (sbx's grace). Shorter in tests, which only check that it's waited out.
const HELD_OUTPUT_GRACE: Duration = if cfg!(test) {
    Duration::from_millis(500)
} else {
    Duration::from_secs(5)
};
const TICK: Duration = Duration::from_millis(50);

/// Set by SIGINT or SIGTERM while a command runs: it is in its own process group, so the
/// terminal's Ctrl-C doesn't reach it and has to be passed on.
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn interrupted(_signal: libc::c_int) {
    INTERRUPTED.store(true, Ordering::SeqCst);
}

/// Routes SIGINT and SIGTERM to `INTERRUPTED` until dropped.
struct Interrupts([(libc::c_int, libc::sighandler_t); 2]);

impl Interrupts {
    fn catch() -> Interrupts {
        INTERRUPTED.store(false, Ordering::SeqCst);
        let handler = interrupted as extern "C" fn(libc::c_int) as libc::sighandler_t;
        // SAFETY: the handler only stores to an atomic; Drop restores the previous handlers.
        Interrupts([libc::SIGINT, libc::SIGTERM].map(|s| (s, unsafe { libc::signal(s, handler) })))
    }
}

impl Drop for Interrupts {
    fn drop(&mut self) {
        for (signal, previous) in self.0 {
            // SAFETY: restores the handler saved in `catch`.
            unsafe { libc::signal(signal, previous) };
        }
    }
}

/// A Go-style duration as sbx takes it: `90s`, `1.5s`, `1m30s`, `2h`.
pub fn parse_timeout(text: &str) -> Result<Duration> {
    let mut rest = text;
    let mut total = 0.0;
    if rest.is_empty() {
        bail!("invalid duration \"{text}\"");
    }
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(rest.len());
        let number: f64 = rest[..digits]
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid duration \"{text}\""))?;
        rest = &rest[digits..];
        let end = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let seconds = match &rest[..end] {
            "ns" => 1e-9,
            "us" | "µs" | "μs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            "" => bail!("missing unit in duration \"{text}\""),
            unit => bail!("unknown unit \"{unit}\" in duration \"{text}\""),
        };
        total += number * seconds;
        rest = &rest[end..];
    }
    Duration::try_from_secs_f64(total)
        .map_err(|_| anyhow::anyhow!("duration \"{text}\" is too long"))
}

/// One command through `sh -c`, its output written as it arrives. The error says how it failed.
fn run_one(
    out: &mut impl Write,
    terminal: bool,
    phase: Phase,
    c: &HostCommand,
    vars: &Vars,
) -> Result<()> {
    let timeout = c.timeout.as_deref().map(parse_timeout).transpose()?;
    // One stream, in the order the command wrote it: stdout and stderr share a pipe.
    let (output, writer) = std::io::pipe().context("making a pipe for the command's output")?;
    let mut command = Command::new("sh");
    command
        .args(["-c", &c.command])
        .envs(vars.env(phase))
        .stdin(Stdio::null())
        .stdout(writer.try_clone().context("sharing the output pipe")?)
        .stderr(writer)
        // Its own group, so ending it ends what it started too.
        .process_group(0);
    if let Some(dir) = &c.workdir {
        command.current_dir(dir);
    }
    let _interrupts = Interrupts::catch();
    let mut child = command.spawn().with_context(|| match &c.workdir {
        Some(dir) => format!("running sh in {dir}"),
        None => "running sh".to_string(),
    })?;
    // Our copies of the pipe's write end: the output ends only once the command's are closed.
    drop(command);
    let result = watch(out, terminal, &mut child, output, timeout, c);
    if result.is_err() {
        // SAFETY: signals the group this child leads; nothing else is in it.
        unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
    }
    let _ = child.wait();
    result
}

/// The longest line passed on whole; a longer one (binary output, a progress bar without newlines)
/// is passed on in pieces of this size, so memory stays bounded.
const MAX_LINE: usize = 64 * 1024;
/// Lines read ahead of the terminal; past that the command waits.
const MAX_QUEUED: usize = 64;

/// Sends `output` line by line, without the newline, until it ends or nobody listens.
fn read_lines(mut output: impl Read, lines: &mpsc::SyncSender<Vec<u8>>) {
    let mut line = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = match output.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        for &byte in &chunk[..n] {
            if byte != b'\n' {
                line.push(byte);
            }
            if (byte == b'\n' || line.len() >= MAX_LINE)
                && lines.send(std::mem::take(&mut line)).is_err()
            {
                return;
            }
        }
    }
    if !line.is_empty() {
        let _ = lines.send(line);
    }
}

/// Copies the child's output until it has exited and let go of it. An error means the caller
/// must end the child's group: a timeout, an interrupt, or output still held by a background
/// child after the grace.
fn watch(
    out: &mut impl Write,
    terminal: bool,
    child: &mut std::process::Child,
    output: std::io::PipeReader,
    timeout: Option<Duration>,
    c: &HostCommand,
) -> Result<()> {
    let (lines, received) = mpsc::sync_channel(MAX_QUEUED);
    std::thread::spawn(move || read_lines(output, &lines));
    // A timeout past what `Instant` holds is no deadline at all.
    let deadline = timeout.and_then(|t| Instant::now().checked_add(t));
    let indent = if terminal { "" } else { "      " };
    let mut output_open = true;
    // The exit status, and when the output must have been let go of.
    let mut exited: Option<(std::process::ExitStatus, Instant)> = None;
    loop {
        match received.recv_timeout(TICK) {
            Ok(line) => {
                writeln!(out, "{indent}{}", String::from_utf8_lossy(&line))?;
                out.flush()?;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => output_open = false,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if INTERRUPTED.load(Ordering::SeqCst) {
            bail!("interrupted");
        }
        if exited.is_none()
            && let Some(status) = child.try_wait().context("waiting for the command")?
        {
            exited = Some((status, Instant::now() + HELD_OUTPUT_GRACE));
        }
        if let Some((status, grace)) = exited {
            if !output_open {
                return match status.code() {
                    Some(0) => Ok(()),
                    Some(code) => bail!("exit status {code}"),
                    None => bail!("ended by a signal"),
                };
            }
            if Instant::now() >= grace {
                bail!(
                    "exited while a background child still held its output; redirect that \
                     child's output (e.g. >/dev/null 2>&1) so the command can finish"
                );
            }
        } else if deadline.is_some_and(|d| Instant::now() >= d) {
            bail!(
                "timed out after {}",
                c.timeout.as_deref().unwrap_or_default()
            );
        } else if !output_open {
            // Still running with its output closed: there is nothing to wait on but time.
            std::thread::sleep(TICK);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command(command: &str) -> HostCommand {
        HostCommand {
            name: None,
            command: command.into(),
            workdir: None,
            timeout: None,
        }
    }

    fn vars(dir: &std::path::Path) -> Vars {
        Vars {
            files: vec![dir.join("sbxenv.yaml"), dir.join("local.yaml")],
            project_dir: dir.to_path_buf(),
            sandbox: "web".into(),
            agent: "claude".into(),
            workspace: Some(dir.display().to_string()),
        }
    }

    fn run_in(
        dir: &std::path::Path,
        terminal: bool,
        phase: Phase,
        commands: &[HostCommand],
    ) -> (String, Result<()>) {
        let mut out = Vec::new();
        let result = run(&mut out, terminal, phase, commands, &vars(dir));
        (String::from_utf8(out).unwrap(), result)
    }

    #[test]
    fn both_layouts_of_a_passing_named_command() {
        let d = tempfile::tempdir().unwrap();
        let named = HostCommand {
            name: Some("vars".into()),
            ..command("echo one; echo two >&2")
        };
        let (out, result) = run_in(
            d.path(),
            false,
            Phase::Initialize,
            std::slice::from_ref(&named),
        );
        result.unwrap();
        assert_eq!(
            out,
            "\nHOST INITIALIZE\n  ○ echo one; echo two >&2 (vars)\n      one\n      two\n  \
             ✓ echo one; echo two >&2 (vars) (0s)\n"
        );
        let (out, result) = run_in(d.path(), true, Phase::PostCreate, &[named]);
        result.unwrap();
        assert_eq!(
            out,
            "\n  HOST POST-CREATE\n    ○ echo one; echo two >&2 (vars) — running…\none\ntwo\n    \
             ✓ echo one; echo two >&2 (vars)\n"
        );
    }

    #[test]
    fn nothing_is_printed_without_commands() {
        let d = tempfile::tempdir().unwrap();
        let (out, result) = run_in(d.path(), false, Phase::PreRemove, &[]);
        result.unwrap();
        assert_eq!(out, "");
    }

    #[test]
    fn the_first_failure_stops_the_phase() {
        let d = tempfile::tempdir().unwrap();
        let commands = [
            command("echo ok"),
            command("echo boom >&2; exit 7"),
            command("touch never"),
        ];
        let (out, result) = run_in(d.path(), false, Phase::Initialize, &commands);
        assert_eq!(
            result.unwrap_err().to_string(),
            "initialize[1] (echo boom >&2; exit 7): exit status 7"
        );
        assert!(
            out.ends_with(
                "  ○ echo boom >&2; exit 7\n      boom\n  ✗ echo boom >&2; exit 7 (0s)\n"
            ),
            "{out}"
        );
        assert!(!d.path().join("never").exists());
    }

    #[test]
    fn a_timeout_ends_the_command_and_what_it_started() {
        let d = tempfile::tempdir().unwrap();
        let slow = HostCommand {
            timeout: Some("1s".into()),
            workdir: Some(d.path().display().to_string()),
            ..command("sleep 30 & echo $! > child.pid; wait")
        };
        let (out, result) = run_in(d.path(), false, Phase::Initialize, &[slow]);
        assert_eq!(
            result.unwrap_err().to_string(),
            "initialize[0] (sleep 30 & echo $! > child.pid; wait): timed out after 1s"
        );
        assert!(
            out.contains("  ✗ sleep 30 & echo $! > child.pid; wait (1s)\n"),
            "{out}"
        );
        let pid: libc::pid_t = std::fs::read_to_string(d.path().join("child.pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // SAFETY: signal 0 only asks whether the process exists.
        let alive = || unsafe { libc::kill(pid, 0) } == 0;
        let deadline = Instant::now() + Duration::from_secs(5);
        while alive() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(!alive(), "the background child was left running");
    }

    #[test]
    fn commands_get_the_sbx_variables_and_their_workdir() {
        let d = tempfile::tempdir().unwrap();
        let sub = d.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        let show = HostCommand {
            workdir: Some(sub.display().to_string()),
            ..command("env | grep '^SBX_' | sort; pwd -P")
        };
        let (out, result) = run_in(
            d.path(),
            true,
            Phase::PreRemove,
            std::slice::from_ref(&show),
        );
        result.unwrap();
        let dir = d.path().display();
        let real = std::fs::canonicalize(&sub).unwrap();
        assert!(
            out.contains(&format!(
                "SBX_AGENT=claude\nSBX_ENV_DIR={dir}\nSBX_ENV_FILE={dir}/sbxenv.yaml\n\
                 SBX_ENV_FILES={dir}/sbxenv.yaml:{dir}/local.yaml\nSBX_LIFECYCLE_PHASE=preRemove\n\
                 SBX_SANDBOX_NAME=web\nSBX_WORKSPACE={dir}\n{}\n",
                real.display()
            )),
            "{out}"
        );
        // Mountless: no workspace variable.
        let mut out = Vec::new();
        let mountless = Vars {
            workspace: None,
            ..vars(d.path())
        };
        run(&mut out, true, Phase::Initialize, &[show], &mountless).unwrap();
        assert!(!String::from_utf8(out).unwrap().contains("SBX_WORKSPACE"));
    }

    #[test]
    fn a_timeout_ends_a_command_that_keeps_printing() {
        let d = tempfile::tempdir().unwrap();
        let chatty = HostCommand {
            timeout: Some("1s".into()),
            // Ends by itself, so a missed timeout fails this test instead of hanging it.
            ..command("for i in $(seq 500); do echo tick; sleep 0.01; done")
        };
        let (out, result) = run_in(d.path(), false, Phase::Initialize, &[chatty]);
        let e = result.unwrap_err().to_string();
        assert!(e.ends_with("timed out after 1s"), "{e}");
        assert!(out.contains("      tick\n"), "{out}");
    }

    #[test]
    fn output_left_when_the_command_exits_is_all_printed() {
        let d = tempfile::tempdir().unwrap();
        let (out, result) = run_in(d.path(), false, Phase::Initialize, &[command("seq 5000")]);
        result.unwrap();
        assert_eq!(
            out.lines().filter(|l| l.starts_with("      ")).count(),
            5000
        );
    }

    #[test]
    fn a_timeout_holds_when_the_command_closed_its_output() {
        let d = tempfile::tempdir().unwrap();
        let quiet = HostCommand {
            timeout: Some("1s".into()),
            ..command("exec >/dev/null 2>&1; sleep 30")
        };
        let started = Instant::now();
        let (_, result) = run_in(d.path(), false, Phase::Initialize, &[quiet]);
        assert!(
            result
                .unwrap_err()
                .to_string()
                .ends_with(": timed out after 1s"),
        );
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_background_child_may_outlive_the_command_if_it_lets_go_of_the_output() {
        let d = tempfile::tempdir().unwrap();
        // Redirected: the command is done at once, and the child is left alone.
        let quiet = command("sleep 2 >/dev/null 2>&1 & echo started");
        let started = Instant::now();
        let (out, result) = run_in(d.path(), false, Phase::Initialize, &[quiet]);
        result.unwrap();
        assert!(out.contains("      started\n"), "{out}");
        assert!(started.elapsed() < Duration::from_secs(2), "it didn't wait");
    }

    #[test]
    fn a_background_child_that_holds_the_output_fails_the_command_after_the_grace() {
        let d = tempfile::tempdir().unwrap();
        let held = command("sleep 60 & echo started");
        let started = Instant::now();
        let (_, result) = run_in(d.path(), false, Phase::Initialize, &[held]);
        assert_eq!(
            result.unwrap_err().to_string(),
            "initialize[0] (sleep 60 & echo started): exited while a background child still held \
             its output; redirect that child's output (e.g. >/dev/null 2>&1) so the command can \
             finish"
        );
        let took = started.elapsed();
        assert!(
            took >= HELD_OUTPUT_GRACE && took < Duration::from_secs(20),
            "{took:?}"
        );
    }

    #[test]
    fn timeouts_are_go_durations() {
        let secs = |t: &str| parse_timeout(t).unwrap().as_secs_f64();
        assert_eq!(secs("90s"), 90.0);
        assert_eq!(secs("1.5s"), 1.5);
        assert_eq!(secs("1m30s"), 90.0);
        assert_eq!(secs("2h"), 7200.0);
        assert_eq!(secs("250ms"), 0.25);
        for (bad, why) in [
            ("1day", "unknown unit \"day\" in duration \"1day\""),
            ("5", "missing unit in duration \"5\""),
            ("soon", "invalid duration \"soon\""),
            ("", "invalid duration \"\""),
            (
                "99999999999999999999h",
                "duration \"99999999999999999999h\" is too long",
            ),
        ] {
            assert_eq!(parse_timeout(bad).unwrap_err().to_string(), why);
        }
    }

    #[test]
    fn a_missing_workdir_is_named() {
        let d = tempfile::tempdir().unwrap();
        let lost = HostCommand {
            workdir: Some("/no/such/dir".into()),
            ..command("true")
        };
        let (_, result) = run_in(d.path(), false, Phase::Initialize, &[lost]);
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains("running sh in /no/such/dir"), "{err}");
    }

    #[test]
    fn a_long_line_is_passed_on_in_pieces() {
        let (tx, rx) = mpsc::sync_channel(MAX_QUEUED);
        let input = [vec![b'x'; MAX_LINE + 10], b"\nend".to_vec()].concat();
        read_lines(&input[..], &tx);
        drop(tx);
        let lengths: Vec<usize> = rx.iter().map(|l| l.len()).collect();
        assert_eq!(lengths, [MAX_LINE, 10, 3]);
    }

    #[test]
    fn the_command_runs_as_written() {
        // No line is added before it: `$LINENO` and syntax errors count from its first line.
        let d = tempfile::tempdir().unwrap();
        let (out, result) = run_in(
            d.path(),
            false,
            Phase::Initialize,
            &[command("echo $LINENO")],
        );
        result.unwrap();
        assert!(out.contains("      1\n"), "{out}");
    }
}

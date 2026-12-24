//! What every command runs with: smolvm, settings, paths, the environment, and where output
//! goes and prompt answers come from. Commands live in `cli`; domain code that needs more than one
//! of these takes a `Ctx` too.

use std::collections::BTreeMap;
use std::io::{BufRead, Read, Write};
use std::path::PathBuf;

use crate::config::{Paths, Settings};
use crate::smolvm::{Runner, Smolvm};

/// Everything a command needs; tests build one around a `FakeRunner`.
pub struct Ctx<R: Runner> {
    pub vm: Smolvm<R>,
    pub settings: Settings,
    /// The smolvm `vm` runs, and smolbento's home (`smolvm.home`).
    pub smolvm: crate::smolvm::locate::SmolvmCmd,
    pub paths: Paths,
    /// The OS service manager's units for sandboxes' host sockets (off without one).
    pub services: crate::host_service::HostServices,
    pub cwd: PathBuf,
    pub env: BTreeMap<String, String>,
    /// `util::port_in_use`; tests don't look at the host's ports.
    pub port_in_use: fn(u16) -> bool,
    /// Unix seconds.
    pub now: i64,
    pub stdin_tty: bool,
    /// `--no-input`: never prompt, even on a terminal.
    pub no_input: bool,
    /// Whether stdout is a terminal: progress redraws in place and uses colour only then.
    pub stdout_tty: bool,
    /// Where stored secret values live (OS keychain, or the 0600 file).
    pub store: Box<dyn crate::secrets::store::SecretStore>,
    /// Why config.toml couldn't be loaded; only `diagnose` and `settings` run despite it.
    pub config_error: Option<String>,
    /// Where command output goes; write with `writeln!(&ctx.out, ..)`. Errors and warnings go to
    /// stderr (`eprintln!`).
    pub out: Out,
    /// Where prompts read answers; read with `ctx.read_line()`.
    pub input: In,
    /// The command-line arguments after argv[0], for hints that repeat the command.
    pub args: Vec<String>,
    /// The name the binary was run as (`bento`, `sbx` or `sbt`), for shell completions.
    pub program: String,
}

impl<R: Runner> Ctx<R> {
    /// Whether a prompt may ask: stdin is a terminal and `--no-input` wasn't given.
    pub fn can_prompt(&self) -> bool {
        self.stdin_tty && !self.no_input
    }

    /// All of stdin (or a test's input), for `--value-stdin`.
    pub fn read_to_end(&self) -> std::io::Result<String> {
        let mut all = String::new();
        match &self.input {
            In::Stdin => std::io::stdin().lock().read_to_string(&mut all)?,
            In::Buffer(b) => b.borrow_mut().read_to_string(&mut all)?,
        };
        Ok(all)
    }

    /// One line of input (a prompt's answer), with its line ending; empty at end of input.
    pub fn read_line(&self) -> std::io::Result<String> {
        let mut line = String::new();
        match &self.input {
            In::Stdin => std::io::stdin().lock().read_line(&mut line)?,
            In::Buffer(b) => b.borrow_mut().read_line(&mut line)?,
        };
        Ok(line)
    }
}

/// Prompt input: the process's stdin, or answers a test supplies.
pub enum In {
    Stdin,
    Buffer(std::cell::RefCell<std::io::Cursor<Vec<u8>>>),
}

/// Command output: the process's stdout, or a buffer tests read. Clones share the same output,
/// so a progress reporter can own one without borrowing `Ctx`.
#[derive(Clone)]
pub enum Out {
    Stdout,
    Buffer(std::rc::Rc<std::cell::RefCell<Vec<u8>>>),
}

impl Write for &Out {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Out::Stdout => std::io::stdout().write(buf),
            Out::Buffer(b) => b.borrow_mut().write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Out::Stdout => std::io::stdout().flush(),
            Out::Buffer(_) => Ok(()),
        }
    }
}

/// A command or flag that smolbento doesn't support (yet, or ever). Exits with status 2.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Unsupported(pub String);

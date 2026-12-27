//! The user's clipboard, through the host's own commands: `osascript` on macOS; `wl-paste` and
//! `wl-copy`, else `xclip`, on Linux. Text and PNG images, as they are.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use base64::Engine;

use super::clipboard::{MAX, PNG, Store, TEXT, canonical};
use crate::util::{find_on_path, wait_until};

/// Internal test override: a program that gets copied text on its stdin.
pub(super) const COPY_CMD: &str = "SMOLBENTO_COPY_CMD";

/// How long a command may run: requests are handled one at a time.
const CMD_TIMEOUT: Duration = Duration::from_secs(10);

/// macOS reaches the pasteboard through JavaScript for Automation, which gives a type's bytes
/// unchanged (base64 on the way out, its stdin on the way in) whatever the locale. An image an app
/// copied as TIFF only reads as PNG.
const MAC: &str = "ObjC.import('AppKit');
function run(argv) {
  var name = argv.shift();
  var p = name ? $.NSPasteboard.pasteboardWithName(name) : $.NSPasteboard.generalPasteboard;
  if (argv[0] == 'types') return (ObjC.deepUnwrap(p.types) || []).join('\\n');
  if (argv[0] == 'write') {
    var d = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
    p.clearContents;
    if (!p.setDataForType(d, argv[1])) throw 'the clipboard refused it';
    return '';
  }
  var d = p.dataForType(argv[1]);
  if (d.isNil() && argv[1] == 'public.png') {
    var t = p.dataForType('public.tiff');
    if (!t.isNil()) d = $.NSBitmapImageRep.imageRepWithData(t)
      .representationUsingTypeProperties(4, $.NSDictionary.dictionary);
  }
  return d.isNil() ? '' : ObjC.unwrap(d.base64EncodedStringWithOptions(0));
}";

/// The pasteboard's name for a media type.
fn uti(ty: &str) -> &'static str {
    if ty == TEXT {
        "public.utf8-plain-text"
    } else {
        "public.png"
    }
}

pub struct Tools {
    copy_cmd: Option<String>,
    /// Where the commands are looked for.
    path: Option<String>,
    mac: bool,
    /// The macOS pasteboard used; none is the user's clipboard. Tests name their own.
    pasteboard: String,
}

/// Whether a sandbox can be given this host's clipboard in full: a display, and on Linux the
/// commands that read and write that display's (tck: clipboard@1/required-unsatisfiable-refused).
pub fn available(env: &BTreeMap<String, String>, linux: bool) -> bool {
    let has = |program: &str| find_on_path(env.get("PATH"), program).is_some();
    let set = |k: &str| env.get(k).is_some_and(|v| !v.is_empty());
    super::has_display(env, linux)
        && (!linux
            || (set("DISPLAY") && has("xclip"))
            || (set("WAYLAND_DISPLAY") && has("wl-paste") && has("wl-copy")))
}

impl Tools {
    pub fn new(env: &BTreeMap<String, String>) -> Tools {
        Tools {
            copy_cmd: env.get(COPY_CMD).cloned(),
            path: env.get("PATH").cloned(),
            mac: cfg!(target_os = "macos"),
            pasteboard: String::new(),
        }
    }

    /// Runs the first of `commands` that works, `input` on its stdin. With `capture`, its output.
    fn first(&self, commands: &[(&str, &[&str])], input: &[u8], capture: bool) -> Result<Vec<u8>> {
        let mut last = None;
        for (program, args) in commands {
            match run(
                self.path.as_deref(),
                program,
                args,
                input,
                capture,
                CMD_TIMEOUT,
            ) {
                Ok(out) => return Ok(out),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("no clipboard command")))
    }

    fn mac(&self, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
        let args = [&["-l", "JavaScript", "-e", MAC, &self.pasteboard][..], args].concat();
        self.first(&[("osascript", &args)], input, true)
    }
}

/// The types a listing names, of the two a sandbox is given: macOS's pasteboard types, or the
/// MIME types and X11 targets the Linux commands print.
fn held(listing: &str, mac: bool) -> Vec<&'static str> {
    let names: Vec<String> = listing.lines().map(canonical).collect();
    let has = |names_for: &[&str]| names.iter().any(|n| names_for.contains(&n.as_str()));
    let (text, png): (&[&str], &[&str]) = if mac {
        (&[uti(TEXT)], &[uti(PNG), "public.tiff"])
    } else {
        (&[TEXT], &[PNG])
    };
    let mut types = Vec::new();
    if has(text) {
        types.push(TEXT);
    }
    if has(png) {
        types.push(PNG);
    }
    types
}

impl Store for Tools {
    fn types(&self) -> Result<Vec<&'static str>> {
        if self.mac {
            return Ok(held(
                &String::from_utf8_lossy(&self.mac(&["types"], &[])?),
                true,
            ));
        }
        let list: [(&str, &[&str]); 2] = [
            ("wl-paste", &["--list-types"]),
            ("xclip", &["-selection", "clipboard", "-t", "TARGETS", "-o"]),
        ];
        // Both fail on an empty clipboard.
        let listing = self.first(&list, &[], true).unwrap_or_default();
        Ok(held(&String::from_utf8_lossy(&listing), false))
    }

    fn read(&self, ty: &str) -> Result<Option<Vec<u8>>> {
        let data = if self.mac {
            let text = self.mac(&["read", uti(ty)], &[])?;
            base64::engine::general_purpose::STANDARD
                .decode(text.trim_ascii_end())
                .context("reading the clipboard")?
        } else if !self.types()?.contains(&ty) {
            return Ok(None);
        } else if ty == TEXT {
            let read: [(&str, &[&str]); 2] = [
                ("wl-paste", &["--no-newline", "--type", "text"]),
                (
                    "xclip",
                    &["-selection", "clipboard", "-t", "UTF8_STRING", "-o"],
                ),
            ];
            self.first(&read, &[], true)?
        } else {
            let read: [(&str, &[&str]); 2] = [
                ("wl-paste", &["--no-newline", "--type", PNG]),
                ("xclip", &["-selection", "clipboard", "-t", PNG, "-o"]),
            ];
            self.first(&read, &[], true)?
        };
        // xclip answers with what the clipboard holds, whatever type was asked for, and that
        // may have changed since it was listed: a type the sandbox isn't given mustn't pass as
        // this one.
        let is_type = |d: &[u8]| match ty {
            TEXT => std::str::from_utf8(d).is_ok(),
            _ => d.starts_with(b"\x89PNG"),
        };
        Ok(Some(data).filter(|d| !d.is_empty() && d.len() <= MAX && is_type(d)))
    }

    fn write(&self, ty: &str, data: &[u8]) -> Result<()> {
        if ty != TEXT && ty != PNG {
            bail!("only text and PNG images can be copied to this host's clipboard");
        }
        if let (TEXT, Some(cmd)) = (ty, &self.copy_cmd) {
            return self.first(&[(cmd, &[])], data, false).map(drop);
        }
        if self.mac {
            return self.mac(&["write", uti(ty)], data).map(drop);
        }
        let text: [(&str, &[&str]); 3] = [
            ("wl-copy", &[]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["-b", "-i"]),
        ];
        let png: [(&str, &[&str]); 2] = [
            ("wl-copy", &["--type", PNG]),
            ("xclip", &["-selection", "clipboard", "-t", PNG]),
        ];
        let commands = if ty == TEXT { &text[..] } else { &png[..] };
        self.first(commands, data, false).map(drop)
    }
}

/// Runs a host command with nothing reaching the attached terminal, killing it after `timeout`;
/// `input` goes to its stdin. With `capture` its output is returned, up to a little over what a
/// read may hold (the rest is discarded); without, it has none, as a command that leaves a
/// process holding the clipboard (`wl-copy`, `xclip`) would never close it.
fn run(
    path: Option<&str>,
    program: &str,
    args: &[&str],
    input: &[u8],
    capture: bool,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let program = find_on_path(path, program).unwrap_or_else(|| program.into());
    let mut child = Command::new(&program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(if capture {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("running {}", program.display()))?;
    if let Some(mut stdin) = child.stdin.take() {
        // Its own thread: a command that never reads mustn't block us past the timeout. It ends
        // when the command does (the pipe breaks).
        let input = input.to_vec();
        thread::spawn(move || stdin.write_all(&input));
    }
    let output = child.stdout.take().map(|mut out| {
        thread::spawn(move || {
            let mut kept = Vec::new();
            // Base64 of the most a read holds, and a line end.
            let _ = (&mut out).take(MAX as u64 * 2).read_to_end(&mut kept);
            let _ = std::io::copy(&mut out, &mut std::io::sink());
            kept
        })
    });
    let program = program.display();
    let Some(status) = wait_until(&mut child, Instant::now() + timeout)? else {
        let _ = child.kill();
        let _ = child.wait();
        bail!("{program} didn't finish within {}s", timeout.as_secs());
    };
    if !status.success() {
        bail!("{program} failed ({status})");
    }
    Ok(output.and_then(|o| o.join().ok()).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    fn env(vars: &[(&str, &str)]) -> BTreeMap<String, String> {
        vars.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn script(dir: &Path, name: &str, body: &str) {
        let file = dir.join(name);
        std::fs::write(&file, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// A Linux host's clipboard tools as scripts in `dir`: `xclip` keeps what it's given in
    /// `dir/TYPE` files and lists them, failing when there are none.
    fn linux(dir: &Path) -> Tools {
        let d = dir.display();
        script(
            dir,
            "xclip",
            &format!(
                "t=UTF8_STRING out=\nwhile [ $# -gt 0 ]; do case $1 in -t) t=$2; shift ;; -o) out=1 ;; \
                 -selection) shift ;; esac; shift; done\n\
                 f=$(printf %s \"$t\" | tr / :)\n\
                 if [ \"$t\" = TARGETS ]; then ls {d}/held | tr : / | grep . ; exit; fi\n\
                 if [ -n \"$out\" ]; then cat {d}/held/$f; exit; fi\n\
                 rm -rf {d}/held; mkdir {d}/held; cat > {d}/held/$f"
            ),
        );
        Tools {
            copy_cmd: None,
            path: Some(format!("{d}:/usr/bin:/bin")),
            mac: false,
            pasteboard: String::new(),
        }
    }

    /// tck: clipboard@1/text-delivered, clipboard@1/image-delivered, clipboard@1/typed-write
    #[test]
    fn a_linux_hosts_clipboard_is_read_and_written_through_its_commands() {
        let dir = tempfile::tempdir().unwrap();
        let clip = linux(dir.path());
        // Empty: the commands fail, which is nothing held.
        assert_eq!(clip.types().unwrap(), Vec::<&str>::new());
        assert_eq!(clip.read(TEXT).unwrap(), None);
        clip.write(TEXT, "tëxt\n".as_bytes()).unwrap();
        assert_eq!(clip.types().unwrap(), [TEXT]);
        assert_eq!(clip.read(TEXT).unwrap().unwrap(), "tëxt\n".as_bytes());
        // Not what it holds: nothing, though the command would answer with the text.
        assert_eq!(clip.read(PNG).unwrap(), None);
        clip.write(PNG, b"\x89PNG\0\xff").unwrap();
        assert_eq!(clip.types().unwrap(), [PNG]);
        assert_eq!(clip.read(PNG).unwrap().unwrap(), b"\x89PNG\0\xff");
        assert!(clip.write("text/html", b"x").is_err());
        assert_eq!(clip.types().unwrap(), [PNG]);
    }

    /// On a pasteboard of its own, never the user's clipboard.
    /// tck: clipboard@1/text-delivered, clipboard@1/image-delivered, clipboard@1/typed-write
    #[cfg(target_os = "macos")]
    #[test]
    fn a_macs_pasteboard_is_read_and_written_as_it_is() {
        let mut clip = Tools::new(&env(&[("PATH", "/usr/bin:/bin")]));
        clip.pasteboard = format!("smolbento-test-{}", std::process::id());
        assert_eq!(clip.types().unwrap(), Vec::<&str>::new());
        assert_eq!(clip.read(TEXT).unwrap(), None);
        clip.write(TEXT, "tëxt ☕\n\n".as_bytes()).unwrap();
        assert_eq!(clip.types().unwrap(), [TEXT]);
        assert_eq!(clip.read(TEXT).unwrap().unwrap(), "tëxt ☕\n\n".as_bytes());
        assert_eq!(clip.read(PNG).unwrap(), None);
        clip.write(PNG, b"\x89PNG\0\xff").unwrap();
        assert_eq!(clip.types().unwrap(), [PNG]);
        assert_eq!(clip.read(PNG).unwrap().unwrap(), b"\x89PNG\0\xff");
        assert_eq!(clip.read(TEXT).unwrap(), None);
        clip.write(TEXT, b"").unwrap();
        assert_eq!(clip.read(TEXT).unwrap(), None);
        let release = "ObjC.import('AppKit');function run(a){$.NSPasteboard.pasteboardWithName(a[0]).releaseGlobally}";
        let args = ["-l", "JavaScript", "-e", release, &clip.pasteboard];
        run(
            clip.path.as_deref(),
            "osascript",
            &args,
            &[],
            true,
            CMD_TIMEOUT,
        )
        .unwrap();
    }

    #[test]
    fn a_listing_names_text_and_images_however_the_host_spells_them() {
        let linux = "TARGETS\nTIMESTAMP\nUTF8_STRING\ntext/plain;charset=utf-8\nimage/x-png\n";
        assert_eq!(held(linux, false), [TEXT, PNG]);
        assert_eq!(held("text/html\nimage/jpeg\n", false), Vec::<&str>::new());
        let mac = "public.utf8-plain-text\nNSStringPboardType\npublic.tiff\n";
        assert_eq!(held(mac, true), [TEXT, PNG]);
        assert_eq!(held("public.png", true), [PNG]);
        assert_eq!(held("", true), Vec::<&str>::new());
    }

    /// tck: clipboard@1/required-unsatisfiable-refused
    #[test]
    fn a_host_has_a_clipboard_with_a_display_and_on_linux_its_commands() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_str().unwrap();
        assert!(available(&env(&[]), false));
        assert!(!available(&env(&[("SSH_CONNECTION", "a b c d")]), false));
        let wayland = [("PATH", path), ("WAYLAND_DISPLAY", "wayland-0")];
        let x11 = [("PATH", path), ("DISPLAY", ":0")];
        assert!(!available(&env(&wayland), true));
        script(dir.path(), "wl-paste", "");
        assert!(!available(&env(&wayland), true), "wl-paste alone");
        script(dir.path(), "wl-copy", "");
        assert!(available(&env(&wayland), true));
        assert!(!available(&env(&x11), true), "X11 without xclip");
        script(dir.path(), "xclip", "");
        assert!(available(&env(&x11), true));
        // The commands with no display to use them on.
        assert!(!available(&env(&[("PATH", path)]), true));
        let ssh = [("PATH", path), ("SSH_CONNECTION", "a b c d")];
        assert!(!available(&env(&ssh), true));
    }

    /// As xclip does: whatever was asked for, what the clipboard holds now.
    /// tck: clipboard@1/read-filtered
    #[test]
    fn a_command_answering_with_another_type_is_not_believed() {
        let dir = tempfile::tempdir().unwrap();
        let holding = |print: &str| {
            let list = "echo image/png; echo UTF8_STRING";
            script(
                dir.path(),
                "xclip",
                &format!("case \"$*\" in *TARGETS*) {list} ;; *) {print} ;; esac"),
            );
            Tools {
                copy_cmd: None,
                path: Some(format!("{}:/usr/bin:/bin", dir.path().display())),
                mac: false,
                pasteboard: String::new(),
            }
        };
        let clip = holding("printf 'my password'");
        assert_eq!(clip.read(PNG).unwrap(), None);
        assert_eq!(clip.read(TEXT).unwrap().unwrap(), b"my password");
        let clip = holding("printf '\\211PNG\\r\\n'");
        assert_eq!(clip.read(TEXT).unwrap(), None);
        assert!(clip.read(PNG).unwrap().is_some());
    }

    #[test]
    fn the_override_gets_copied_text() {
        let dir = tempfile::tempdir().unwrap();
        script(
            dir.path(),
            "cmd",
            &format!("cat > {}/got", dir.path().display()),
        );
        let cmd = dir.path().join("cmd").display().to_string();
        let clip = Tools::new(&env(&[(COPY_CMD, &cmd)]));
        clip.write(TEXT, b"two\nlines\n").unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("got")).unwrap(),
            b"two\nlines\n"
        );
        script(dir.path(), "cmd", "exit 3");
        assert!(clip.write(TEXT, b"x").is_err());
        let missing = dir.path().join("missing").display().to_string();
        let clip = Tools::new(&env(&[(COPY_CMD, &missing)]));
        let err = clip.write(TEXT, b"x").unwrap_err();
        assert!(format!("{err:#}").contains("running"), "{err:#}");
    }

    #[test]
    fn a_hung_command_is_killed_at_the_timeout() {
        let dir = tempfile::tempdir().unwrap();
        // Never reads its stdin and never exits on its own.
        script(dir.path(), "hang", "exec sleep 30");
        let program = dir.path().join("hang").display().to_string();
        let started = Instant::now();
        let big = vec![b'x'; 1 << 20];
        let err = run(None, &program, &[], &big, true, Duration::from_millis(300)).unwrap_err();
        assert!(err.to_string().contains("didn't finish"), "{err:#}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    /// tck: clipboard@1/read-bounded
    #[test]
    fn output_past_the_bound_is_discarded_not_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        script(dir.path(), "big", "head -c 20000000 /dev/zero");
        let program = dir.path().join("big").display().to_string();
        let out = run(None, &program, &[], &[], true, CMD_TIMEOUT).unwrap();
        assert_eq!(out.len(), MAX * 2);
    }
}

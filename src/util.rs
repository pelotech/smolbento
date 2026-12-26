//! Small helpers with no dependency on the rest of the crate.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

/// Whether something on the host answers on `localhost:PORT`. On macOS a bind to `127.0.0.1:PORT`
/// succeeds while a service listens on `0.0.0.0:PORT` or `[::]:PORT` (`SO_REUSEADDR`), and then
/// takes that service's loopback connections.
pub fn port_in_use(port: u16) -> bool {
    [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ]
    .into_iter()
    .any(|ip| {
        TcpStream::connect_timeout(&SocketAddr::new(ip, port), Duration::from_millis(200)).is_ok()
    })
}

/// Creates `dir` (and its parents) and makes it the owner's only (0700).
pub fn create_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("setting the mode of {}", dir.display()))
}

/// Unix seconds as an RFC 3339 UTC time.
pub fn rfc3339(secs: i64) -> String {
    let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs.max(0) as u64);
    humantime::format_rfc3339_seconds(at).to_string()
}

/// `s` as one shell word: as is when that's safe, else single-quoted.
pub fn shell_word(s: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:=@%+,".contains(c);
    if !s.is_empty() && s.chars().all(plain) {
        s.to_string()
    } else {
        sh_quote(s)
    }
}

/// The distinct `values`, in the order first seen.
pub fn union<'a>(values: impl Iterator<Item = &'a String>) -> Vec<String> {
    let mut union: Vec<String> = Vec::new();
    for v in values {
        if !union.contains(v) {
            union.push(v.clone());
        }
    }
    union
}

/// Flushes `f` to disk. Unit tests skip it: on macOS `sync_all` is `F_FULLFSYNC`, which made
/// up over half of `just test`.
pub fn sync(f: &std::fs::File) -> std::io::Result<()> {
    if cfg!(test) {
        return Ok(());
    }
    f.sync_all()
}

/// Single-quotes `s` for `sh -c`.
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Waits for `child` to exit until `until`, polling; `None` when it is still running then.
pub fn wait_until(
    child: &mut std::process::Child,
    until: std::time::Instant,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if std::time::Instant::now() >= until {
            return Ok(None);
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// How long a command that hands over a login or secret may take, a prompt to unlock a password
/// manager included.
pub const COMMAND_LIMIT: Duration = Duration::from_secs(60);

/// Runs `cmd` with `input` on stdin. Collects its stdout when it succeeds, else its stderr: a
/// process it left behind may hold the other open. One still running after `limit`, or
/// whose output a process it left behind holds open, is `None` (and killed): waiting for it could
/// take forever.
pub fn run_limited(cmd: &mut Command, input: &[u8], limit: Duration) -> Result<Option<Output>> {
    let until = Instant::now() + limit;
    // Not in its own process group: a command that asks on the terminal would be stopped.
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {}", cmd.get_program().display()))?;
    // A command that doesn't read it may be gone already.
    let _ = child.stdin.take().expect("piped stdin").write_all(input);
    let stdout = read_all(child.stdout.take().expect("piped stdout"));
    let stderr = read_all(child.stderr.take().expect("piped stderr"));
    let Some(status) = wait_until(&mut child, until)? else {
        let _ = child.kill();
        let _ = child.wait();
        return Ok(None);
    };
    let text = |rx: mpsc::Receiver<Vec<u8>>| {
        rx.recv_timeout(until.saturating_duration_since(Instant::now()))
            .ok()
    };
    let (stdout, stderr) = if status.success() {
        (text(stdout), Some(Vec::new()))
    } else {
        (Some(Vec::new()), text(stderr))
    };
    Ok(stdout.zip(stderr).map(|(stdout, stderr)| Output {
        status,
        stdout,
        stderr,
    }))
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

/// Sets `key` in `env` to `value` unless it is already set.
pub fn env_default(env: &mut Vec<(String, String)>, key: &str, value: impl Into<String>) {
    if !env.iter().any(|(k, _)| k == key) {
        env.push((key.into(), value.into()));
    }
}

pub fn host_uid() -> u32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

/// `sha256:<hex>`, the form OCI digests take.
pub fn sha256_digest(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

/// The hex SHA-256 of a file's contents, read in a stream.
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Parses `40g`, `512m`, `1TiB` or a byte count into bytes; `what` names the value in errors.
pub fn parse_size(value: &str, what: &str) -> Result<u64> {
    let v = value.trim().to_ascii_lowercase();
    let split = (v.find(|c: char| !c.is_ascii_digit() && c != '.')).unwrap_or(v.len());
    let (num, unit) = v.split_at(split);
    // `1.5g` is read exactly: 15 g / 10.
    let (whole, fraction) = num.split_once('.').unwrap_or((num, ""));
    let digits: Option<u128> = format!("{whole}{fraction}").parse().ok();
    let tenths = u32::try_from(fraction.len())
        .ok()
        .and_then(|n| 10u128.checked_pow(n));
    let (Some(n), Some(tenths)) = (digits.filter(|_| !whole.is_empty()), tenths) else {
        bail!("invalid {what} '{value}'");
    };
    let shift = match unit.trim_end_matches(['b', 'i']) {
        "" => 0,
        "k" => 10,
        "m" => 20,
        "g" => 30,
        "t" => 40,
        _ => bail!("invalid {what} unit in '{value}' (use k, m, g or t)"),
    };
    let bytes =
        (n.checked_mul(1 << shift)).with_context(|| format!("{what} '{value}' is too large"))?;
    if bytes % tenths != 0 {
        bail!("{what} '{value}' isn't a whole number of bytes");
    }
    u64::try_from(bytes / tenths).with_context(|| format!("{what} '{value}' is too large"))
}

/// `parse_size` in whole GiB, rounded up and at least 1, as smolvm's disk sizes take them.
pub fn size_gib(value: &str, what: &str) -> Result<u32> {
    let bytes = parse_size(value, what)?;
    let gib = bytes.div_ceil(1 << 30).max(1);
    u32::try_from(gib).with_context(|| format!("{what} '{value}' is too large"))
}

/// `path` with a leading `~/` replaced by `env`'s `HOME`; `None` for any other path.
pub fn expand_home(path: &str, env: &BTreeMap<String, String>) -> Result<Option<PathBuf>> {
    let Some(rest) = path.strip_prefix("~/") else {
        return Ok(None);
    };
    let home = env.get("HOME").context("HOME is not set")?;
    Ok(Some(Path::new(home).join(rest)))
}

/// The first `name` that is a file in a directory of `path` (a `PATH` value); `None` without one.
pub fn find_on_path(path: Option<impl AsRef<OsStr>>, name: impl AsRef<Path>) -> Option<PathBuf> {
    std::env::split_paths(path?.as_ref())
        .map(|d| d.join(&name))
        .find(|p| p.is_file())
}

/// Runs `fut` to its end on a new single-threaded runtime, with the TLS provider HTTPS clients
/// need; `what` names the client in the error. Sync: it must not be called from inside a runtime.
pub fn block_on<T>(what: &str, fut: impl Future<Output = Result<T>>) -> Result<T> {
    // reqwest's no-provider rustls build needs a default. Err means one is already installed.
    // shortcut: rustls 0.23.48 deprecates ring (no post-quantum kx); move to aws-lc-rs with smolvm-credentials.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .with_context(|| format!("starting the {what}"))?
        .block_on(fut)
}

/// Prints `warning: …` to stderr without panicking: `eprintln!` panics when stderr is gone (the
/// terminal hung up), and warnings are printed from cleanup paths that must finish.
#[macro_export]
macro_rules! warning {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), "warning: {}", format_args!($($arg)*));
    }};
}

/// `path` cleaned lexically: `.` dropped, `..` taking the component before it (none above the
/// root), repeated and trailing `/` collapsed. No file system access, so links aren't followed
/// (std's `absolute` keeps `..`).
pub fn clean_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut clean = PathBuf::new();
    for c in path.components() {
        match c {
            Component::ParentDir => {
                clean.pop();
            }
            Component::CurDir => {}
            c => clean.push(c),
        }
    }
    clean
}

/// Goes before a guest script (run as root) that uses `mount` or `umount`: defines them through
/// perl's `syscall` in an image without them, as Docker's hardened agent images are. Takes only the
/// forms our scripts use: `mount --bind SRC DIR`, `mount -o remount,bind,ro DIR`, `mount -t tmpfs
/// [-o OPTIONS] tmpfs DIR`, `mount -t ext4 -o OPTIONS DEVICE DIR` and `umount [-l] DIR`.
pub const MOUNT_SH: &str = r#"command -v mount >/dev/null 2>&1 && command -v umount >/dev/null 2>&1 || {
sys() {
command -v perl >/dev/null 2>&1 || { echo "the image has neither mount nor perl" >&2; return 127; }
perl -e 'my ($op, $src, $dir, $type, $flags, $data) = @ARGV;
my ($mount, $umount) = `uname -m` =~ /x86_64/ ? (165, 166) : (40, 39);
my $r = $op eq "mount" ? syscall($mount, $src, $dir, $type, $flags + 0, $data) : syscall($umount, $dir, $flags + 0);
$r == 0 or die "$op $dir: $!\n";' "$@"
}
mount() {
case "$1 $2" in
"--bind "*) sys mount "$2" "$3" none 4096 "" ;;
"-o remount,bind,ro") sys mount none "$3" none 4129 "" ;;
"-t ext4") sys mount "$5" "$6" ext4 0 "$4" ;;
"-t tmpfs") if [ "$3" = -o ]; then sys mount tmpfs "$6" tmpfs 0 "$4"; else sys mount tmpfs "$4" tmpfs 0 ""; fi ;;
*) echo "mount: unsupported: $*" >&2; return 1 ;;
esac
}
umount() { if [ "$1" = -l ]; then sys umount "" "$2" "" 2; else sys umount "" "$1" "" 0; fi; }
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    /// With only a stand-in `perl` on the PATH, each form reaches it as the kernel's arguments.
    #[cfg(unix)]
    #[test]
    fn mount_falls_back_to_perl() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let perl = t.path().join("perl");
        std::fs::write(
            &perl,
            "#!/bin/sh\nshift 2\nprintf '[%s]' \"$@\"\necho\nexit 3\n",
        )
        .unwrap();
        std::fs::set_permissions(&perl, std::fs::Permissions::from_mode(0o755)).unwrap();
        let run = |script: &str| {
            let out = std::process::Command::new("/bin/sh")
                .args(["-c", &format!("{MOUNT_SH}{script}")])
                .env("PATH", t.path())
                .output()
                .unwrap();
            (
                out.status.code(),
                String::from_utf8(out.stdout).unwrap(),
                String::from_utf8(out.stderr).unwrap(),
            )
        };
        for (script, want) in [
            (
                "mount --bind '/a b' /d",
                "[mount][/a b][/d][none][4096][]\n",
            ),
            (
                "mount -o remount,bind,ro /d",
                "[mount][none][/d][none][4129][]\n",
            ),
            (
                "mount -t tmpfs -o mode=1777 tmpfs /d",
                "[mount][tmpfs][/d][tmpfs][0][mode=1777]\n",
            ),
            (
                "mount -t tmpfs tmpfs /d",
                "[mount][tmpfs][/d][tmpfs][0][]\n",
            ),
            (
                "mount -t ext4 -o discard /dev/vdc /d",
                "[mount][/dev/vdc][/d][ext4][0][discard]\n",
            ),
            ("umount /d", "[umount][][/d][][0]\n"),
            ("umount -l /d", "[umount][][/d][][2]\n"),
        ] {
            let (code, out, err) = run(script);
            assert_eq!((code, out.as_str()), (Some(3), want), "{script}: {err}");
        }
        std::fs::remove_file(&perl).unwrap();
        let (code, _, err) = run("mount --bind /a /d");
        assert_eq!(code, Some(127));
        assert_eq!(err, "the image has neither mount nor perl\n");
    }

    #[test]
    fn size_units() {
        assert_eq!(parse_size("40g", "size").unwrap(), 40 << 30);
        assert_eq!(parse_size("1TiB", "size").unwrap(), 1 << 40);
        assert_eq!(parse_size(" 7 ", "size").unwrap(), 7);
        assert_eq!(parse_size("1.5g", "size").unwrap(), 1536 << 20);
        // Too close to 1g for a float to tell apart.
        assert_ne!(
            parse_size("1.0000000000000001g", "size").ok(),
            Some(1 << 30)
        );
        let err = parse_size("20x", "cache size").unwrap_err().to_string();
        assert!(err.contains("invalid cache size unit"), "{err}");
        assert!(parse_size("", "size").is_err());
        assert!(parse_size("-1g", "size").is_err());
    }

    #[test]
    fn a_file_hashes_like_its_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        std::fs::write(&path, b"abc").unwrap();
        assert_eq!(
            format!("sha256:{}", sha256_file(&path).unwrap()),
            sha256_digest(b"abc")
        );
    }
}

/// Bytes `path` takes on disk, everything under it included: allocated blocks, so a sparse disk
/// image counts what it holds, not its size. Links aren't followed; what can't be read counts 0.
pub fn disk_usage(path: &std::path::Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    let own = meta.blocks() * 512;
    if !meta.is_dir() {
        return own;
    }
    let entries = std::fs::read_dir(path).into_iter().flatten().flatten();
    own + entries.map(|e| disk_usage(&e.path())).sum::<u64>()
}

/// `n` bytes as Docker (and sbx) print them: decimal units, four significant digits (`5.929GB`,
/// `817MB`, `0B`).
pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "kB", "MB", "GB", "TB"];
    let (mut v, mut unit) = (n as f64, 0);
    while v >= 1000.0 && unit < UNITS.len() - 1 {
        v /= 1000.0;
        unit += 1;
    }
    let digits = if v >= 100.0 {
        1
    } else if v >= 10.0 {
        2
    } else {
        3
    };
    let text = format!("{v:.digits$}");
    let text = if text.contains('.') {
        text.trim_end_matches('0').trim_end_matches('.')
    } else {
        &text
    };
    format!("{text}{}", UNITS[unit])
}

#[cfg(test)]
mod size_tests {
    #[test]
    fn human_bytes_as_docker() {
        assert_eq!(super::human_bytes(0), "0B");
        assert_eq!(super::human_bytes(999), "999B");
        assert_eq!(super::human_bytes(817_000_000), "817MB");
        assert_eq!(super::human_bytes(5_928_946_740), "5.929GB");
        assert_eq!(super::human_bytes(5_964_000), "5.964MB");
    }

    #[test]
    fn disk_usage_sums_a_tree() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("sub")).unwrap();
        std::fs::write(d.path().join("sub/f"), vec![1u8; 10_000]).unwrap();
        assert!(super::disk_usage(d.path()) >= 10_000);
        assert_eq!(super::disk_usage(&d.path().join("missing")), 0);
    }
}

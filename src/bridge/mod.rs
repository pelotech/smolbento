//! The browser and clipboard bridge: guest shims (`xdg-open`, `wl-copy`, …) that reach the host
//! over a socket smolvm mounts into the sandbox, served while a user is attached.

mod clipboard;
mod host;
mod http;
pub(crate) mod listener;
mod relay;
mod shims;
mod tools;

use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

pub use clipboard::Grant;
pub use host::{Allowed, attach, handlers, has_display, open, opens_file};
pub use http::{Handlers, serve, serve_connection};
pub use listener::Server;
pub use shims::{install_cmd, remove_cmd};
pub use tools::available as clipboard_available;

/// Where the host socket appears in the guest (`--mount-socket`).
pub const GUEST_SOCKET: &str = "/run/smolbento/bridge.sock";
/// The guest shim that opens URLs, as `BROWSER` names it (`shims`).
pub const GUEST_OPENER: &str = "/usr/local/bin/xdg-open";

/// The sandbox's host socket: `/tmp/sbt-<uid>/<first 16 hex of sha256(name)>.sock`. Short on every
/// OS (macOS caps socket paths near 104 bytes) and fixed at create, so it can't follow `TMPDIR`.
pub fn host_socket(name: &str) -> PathBuf {
    socket_in(crate::util::host_uid(), name)
}

/// The sandbox's host SSH agent socket (`ssh-agent@1`), beside its bridge socket:
/// `/tmp/sbt-<uid>/<first 16 hex of sha256(name)>.agent.sock`.
pub fn agent_socket(name: &str) -> PathBuf {
    agent_socket_in(crate::util::host_uid(), name)
}

/// The directory of this user's host sockets, `/tmp/sbt-<uid>`.
pub fn socket_dir() -> PathBuf {
    dir_of(crate::util::host_uid())
}

fn dir_of(uid: u32) -> PathBuf {
    PathBuf::from(format!("/tmp/sbt-{uid}"))
}

fn socket_in(uid: u32, name: &str) -> PathBuf {
    dir_of(uid).join(format!("{}.sock", socket_id(name)))
}

fn agent_socket_in(uid: u32, name: &str) -> PathBuf {
    dir_of(uid).join(format!("{}.agent.sock", socket_id(name)))
}

fn socket_id(name: &str) -> String {
    hex::encode(Sha256::digest(name.as_bytes()))[..16].to_string()
}

/// Whether `dir` is private to this user, for a sandbox's socket (checked at create and at every
/// start): see `private_dir`.
pub fn ensure_private_dir(dir: &Path) -> bool {
    private_dir(dir, crate::util::host_uid()).is_ok()
}

/// Creates `dir` 0700 if it is missing; otherwise it must be a real directory (not a symlink)
/// that `uid` owns with mode 0700. In the shared `/tmp`, another user could create it first and
/// receive what the sandbox sends. One that is ours but open to others is refused rather than
/// tightened: a socket may have been planted in it while it was open.
fn private_dir(dir: &Path, uid: u32) -> anyhow::Result<()> {
    use anyhow::Context;
    match fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
    {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
            return Err(e).with_context(|| format!("creating {}", dir.display()));
        }
        _ => {}
    }
    let m = fs::symlink_metadata(dir)?;
    if !m.is_dir() || m.uid() != uid {
        anyhow::bail!("{} isn't a directory owned by you", dir.display());
    }
    let mode = m.mode() & 0o777;
    if mode != 0o700 {
        anyhow::bail!(
            "{} has mode {mode:o}, not 700: others may have changed what is in it; remove it and \
             try again",
            dir.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_socket_is_short_and_per_user_and_name() {
        let p = socket_in(501, "claude-myrepo");
        let s = p.display().to_string();
        assert!(
            s.starts_with("/tmp/sbt-501/") && s.ends_with(".sock"),
            "{s}"
        );
        let file = p.file_stem().unwrap().to_str().unwrap();
        assert_eq!(file.len(), 16);
        assert!(file.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(
            file,
            &hex::encode(Sha256::digest(b"claude-myrepo"))[..16],
            "first 16 hex of sha256(name)"
        );
        assert_ne!(p, socket_in(501, "other"));
        assert_ne!(p, socket_in(502, "claude-myrepo"));
        // Well under macOS's ~104-byte socket path limit, whatever the name.
        assert!(socket_in(u32::MAX, &"x".repeat(200)).as_os_str().len() < 50);
        assert_eq!(p.parent().unwrap(), dir_of(501));
    }

    #[test]
    fn the_agent_socket_sits_beside_the_bridge_socket() {
        let id = &hex::encode(Sha256::digest(b"claude-myrepo"))[..16];
        assert_eq!(
            agent_socket_in(501, "claude-myrepo"),
            PathBuf::from(format!("/tmp/sbt-501/{id}.agent.sock"))
        );
        assert_eq!(agent_socket("a").parent(), host_socket("a").parent());
        assert!(
            agent_socket_in(u32::MAX, &"x".repeat(200))
                .as_os_str()
                .len()
                < 60
        );
    }

    #[test]
    fn a_socket_dir_must_be_ours_a_real_dir_and_0700() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let me = crate::util::host_uid();
        // Missing: created 0700.
        let dir = tmp.path().join("sbt");
        assert!(private_dir(&dir, me).is_ok());
        let mode = fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        assert!(private_dir(&dir, me).is_ok(), "an existing private dir");
        // Someone else's (as another uid would see it).
        assert!(private_dir(&dir, me + 1).is_err());
        // Readable by others.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(private_dir(&dir, me).is_err());
        // A symlink to a private dir, or a file.
        let real = tmp.path().join("real");
        fs::DirBuilder::new().mode(0o700).create(&real).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(private_dir(&link, me).is_err());
        let file = tmp.path().join("file");
        fs::write(&file, "").unwrap();
        assert!(private_dir(&file, me).is_err());
    }
}

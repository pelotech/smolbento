//! Mounts the kits' `volume@1`s, before anything else of a start runs in the sandbox.

use super::labels::VolumeMount;
use crate::kits::volume::{BLANK_SIZE, NewVolume};
use crate::util::sh_quote;

/// Where smolvm's own guest tools are mounted while a new disk grows.
pub const TOOLS: &str = "/run/smolbento-tools";

/// Whether a new volume needs `TOOLS`: only one larger than the blank disk it's copied from.
pub fn needs_tools(new: &[NewVolume]) -> bool {
    new.iter().any(|v| v.size() > BLANK_SIZE)
}

/// Mounts `volumes` (parents first; the disks are attached in the same order), after growing the
/// `new` ones to their size. tck: volume@1/mounted-before-hooks
pub fn mount_script(volumes: &[VolumeMount], new: &[NewVolume]) -> String {
    let mut s = format!("{}set -e\n", crate::util::MOUNT_SH);
    let mut devices = ('c'..='z').map(|c| format!("/dev/vd{c}"));
    for v in volumes {
        let dir = sh_quote(&v.path);
        if v.disk.is_none() {
            // The agent's, as a new disk's root is. tck: volume@1/agent-writable-root
            let mut opts = vec!["uid=1000,gid=1000".to_string()];
            opts.extend(v.size.map(|n| format!("size={n}")));
            opts.extend(v.mode.as_ref().map(|m| format!("mode={m}")));
            let opts = opts.join(",");
            s.push_str(&format!(
                "mkdir -p {dir}\nmount -t tmpfs -o {opts} tmpfs {dir}\n"
            ));
            continue;
        }
        let dev = devices.next().unwrap_or_default();
        let new = new.iter().find(|n| n.path() == v.path);
        if new.is_some_and(|n| n.size() > BLANK_SIZE) {
            // Its programs are linked to its own C library, which the image may not have.
            s.push_str(&format!(
                "$(ls {TOOLS}/lib/ld-musl-*) --library-path {TOOLS}/lib:{TOOLS}/usr/lib \
                 {TOOLS}/usr/sbin/resize2fs -f {dev}\n"
            ));
        }
        // `discard`: space freed in the sandbox is freed on the host.
        s.push_str(&format!(
            "mkdir -p {dir}\nmount -t ext4 -o discard {dev} {dir}\n"
        ));
        if new.is_some() {
            // tck: volume@1/initially-empty, volume@1/agent-writable-root
            s.push_str(&format!("rmdir {dir}/lost+found\n"));
            // The engine's store stays root's.
            if !v.is_engine_store() {
                s.push_str(&format!("chown 1000:1000 {dir}\n"));
            }
            if let Some(m) = &v.mode {
                s.push_str(&format!("chmod {m} {dir}\n"));
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kits::resolve::Volume;

    #[test]
    fn a_script_mounts_parents_first_and_prepares_only_new_ones() {
        let root = tempfile::tempdir().unwrap();
        let vol = |path: &str, tmpfs, size, mode: Option<&str>| Volume {
            kit: "k".into(),
            path: path.into(),
            tmpfs,
            size,
            mode: mode.map(Into::into),
        };
        let asked = [
            vol("/data/my cache", false, Some(1 << 30), Some("0700")),
            vol("/data", false, None, None),
            vol("/data/tmp", true, Some(1024), Some("1777")),
        ];
        let (mounts, new) = crate::kits::volume::plan(root.path(), "dev", &asked).unwrap();
        assert!(needs_tools(&new));
        let script = |new: &[_]| {
            let s = mount_script(&mounts, new);
            s.split_once("set -e\n").unwrap().1.to_string()
        };
        assert_eq!(
            script(&new),
            "mkdir -p '/data'\nmount -t ext4 -o discard /dev/vdc '/data'\nrmdir '/data'/lost+found\n\
             chown 1000:1000 '/data'\n\
             $(ls /run/smolbento-tools/lib/ld-musl-*) --library-path \
             /run/smolbento-tools/lib:/run/smolbento-tools/usr/lib \
             /run/smolbento-tools/usr/sbin/resize2fs -f /dev/vdd\n\
             mkdir -p '/data/my cache'\nmount -t ext4 -o discard /dev/vdd '/data/my cache'\n\
             rmdir '/data/my cache'/lost+found\nchown 1000:1000 '/data/my cache'\n\
             chmod 0700 '/data/my cache'\n\
             mkdir -p '/data/tmp'\nmount -t tmpfs -o uid=1000,gid=1000,size=1024,mode=1777 tmpfs '/data/tmp'\n"
        );
        // The engine's store stays root's.
        let (engine, new) = crate::kits::volume::plan_engine(root.path(), "dev", 1 << 30).unwrap();
        let s = mount_script(&engine, &new);
        assert!(
            s.contains("/dev/vdd '/var/lib/docker'") && !s.contains("chown"),
            "{s}"
        );
        // tck: volume@1/reattach-preserves-state
        let again = script(&[]);
        assert!(
            !again.contains("chown") && !again.contains("resize2fs"),
            "{again}"
        );
    }
}

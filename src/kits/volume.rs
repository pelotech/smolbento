//! `volume@1`: the disk files that keep a sandbox's block volumes, one ext4 disk per path. They
//! belong to the sandbox's name and outlive it, in `host_mount`'s layout and records.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use super::host_mount::{self, Record};
use super::resolve::Volume;
use crate::sandbox::labels::VolumeMount;

/// The size of the blank filesystem in smolvm's template, and sbx's default volume size.
pub const BLANK_SIZE: u64 = 512 << 20;
/// `/dev/vdc` to `/dev/vdz`.
pub const MAX_DISKS: usize = 24;

/// A volume this create allocates. Its record is written once the sandbox is made, so a disk
/// without one is a failed create's, and the next create starts it over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewVolume {
    pub disk: PathBuf,
    record: Record,
}

impl NewVolume {
    pub fn path(&self) -> &str {
        &self.record.path
    }

    pub fn size(&self) -> u64 {
        disk_size(self.record.size)
    }
}

/// The size of the disk for a volume asked for with `size`.
pub fn disk_size(size: Option<u64>) -> u64 {
    size.unwrap_or(0).max(BLANK_SIZE)
}

/// What owns a sandbox's volumes: its name, in one case as sandbox names are compared.
fn owner(sandbox: &str) -> String {
    sandbox.to_ascii_lowercase()
}

/// How `sandbox` mounts `volumes`, parents first, and which of them are new. Changes nothing.
/// tck: volume@1/name-and-path-identity
pub fn plan(
    root: &Path,
    sandbox: &str,
    volumes: &[Volume],
) -> Result<(Vec<VolumeMount>, Vec<NewVolume>)> {
    let owner = owner(sandbox);
    let (mut mounts, mut new) = (Vec::new(), Vec::new());
    for v in volumes {
        let disk = host_mount::managed_dir(root, &owner, &v.path);
        let kept = host_mount::read_record(&disk)?;
        if let Some(r) = &kept {
            check_same(sandbox, v, r)?;
            // tck: volume@1/no-silent-rollback
            if !disk.is_file() {
                bail!(
                    "the disk of {sandbox}'s volume {} is gone: {}\n  try: put it back, or bento \
                     volume rm {} to start empty",
                    v.path,
                    disk.display(),
                    host_mount::id(&disk)
                );
            }
        } else if !v.tmpfs {
            new.push(NewVolume {
                disk: disk.clone(),
                record: Record {
                    owner: owner.clone(),
                    path: v.path.clone(),
                    size: v.size,
                    mode: v.mode.clone(),
                },
            });
        }
        mounts.push(VolumeMount {
            path: v.path.clone(),
            disk: (!v.tmpfs).then(|| disk.display().to_string()),
            size: v.size,
            mode: v.mode.clone(),
        });
    }
    if mounts.iter().filter(|m| m.disk.is_some()).count() > MAX_DISKS {
        bail!("a sandbox can have at most {MAX_DISKS} volumes");
    }
    mounts.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((mounts, new))
}

/// The disks of `sandbox`'s Docker engine store (`dockerd@1`), `size` bytes each. They are the
/// sandbox's own: `recreate` keeps them, with their size, and `remove_all` deletes them with it.
/// tck: dockerd@1/storage-private-and-persistent
pub fn plan_engine(
    root: &Path,
    sandbox: &str,
    size: u64,
) -> Result<(Vec<VolumeMount>, Vec<NewVolume>)> {
    let volumes = (super::resolve::ENGINE_STORE.iter())
        .map(|path| {
            let disk = host_mount::managed_dir(root, &owner(sandbox), path);
            // A record whose disk is gone has nothing to keep: the disk is made again.
            let kept = host_mount::read_record(&disk)?.filter(|_| disk.is_file());
            if kept.is_none() {
                let _ = std::fs::remove_file(disk.with_extension("json"));
            }
            Ok(Volume {
                kit: "docker".into(),
                path: path.to_string(),
                tmpfs: false,
                size: kept.map_or(Some(size), |r| r.size),
                mode: None,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    plan(root, sandbox, &volumes)
}

/// Deletes the disks kept for `sandbox` under `root`.
pub fn remove_all(root: &Path, sandbox: &str) -> Result<()> {
    kept(root, Some(sandbox))?
        .iter()
        .try_for_each(host_mount::remove)
}

/// tck: volume@1/recreate-config-compatible
fn check_same(sandbox: &str, v: &Volume, kept: &Record) -> Result<()> {
    let show = |s: Option<String>| s.unwrap_or_else(|| "unset".into());
    let bytes = |s: Option<u64>| show(s.map(|n| format!("{n} bytes")));
    let (setting, was, now) = if v.tmpfs {
        ("tmpfs", "false".into(), "true".into())
    } else if v.size != kept.size {
        ("size", bytes(kept.size), bytes(v.size))
    } else if v.mode != kept.mode {
        ("mode", show(kept.mode.clone()), show(v.mode.clone()))
    } else {
        return Ok(());
    };
    bail!(
        "{sandbox}'s kept volume {} has {setting} {was}, and kit {} asks for {now}\n  try: the \
         earlier kit, or bento volume rm (deletes its data; bento volume ls --sandbox {sandbox} \
         shows its name)",
        v.path,
        v.kit
    )
}

/// Makes the disks: copies of `template`, smolvm's blank ext4 disk, as long as their size.
pub fn allocate(template: &Path, new: &[NewVolume]) -> Result<()> {
    for v in new {
        host_mount::create_parent(&v.disk)
            .and_then(|()| copy_blank(template, &v.disk, v.size()))
            .with_context(|| {
                format!(
                    "making the disk of volume {} from {}",
                    v.path(),
                    template.display()
                )
            })?;
    }
    Ok(())
}

/// Copies the filesystem at the start of `template`, leaving the empty parts out of the new file.
fn copy_blank(template: &Path, disk: &Path, size: u64) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut from = std::fs::File::open(template)?.take(BLANK_SIZE);
    let mut to = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(disk)?;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = from.by_ref().take(1 << 20).read_to_end(&mut buf)?;
        if n == 0 {
            break;
        }
        if buf.iter().all(|b| *b == 0) {
            to.seek(SeekFrom::Current(n as i64))?;
        } else {
            to.write_all(&buf)?;
        }
    }
    to.set_len(size)?;
    to.sync_all()
}

/// Ends a create: its new disks are kept from now on, or go with the sandbox that failed.
pub fn settle(new: &[NewVolume], created: bool) -> Result<()> {
    for v in new {
        if created {
            host_mount::write_record(&v.disk, &v.record)?;
        } else {
            let _ = std::fs::remove_file(&v.disk);
        }
    }
    Ok(())
}

/// `sandbox`'s kept volumes, or everyone's.
pub fn kept(root: &Path, sandbox: Option<&str>) -> Result<Vec<host_mount::Kept>> {
    let mut all = host_mount::kept(root)?;
    if let Some(s) = sandbox {
        all.retain(|k| k.owner == owner(s));
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vol(path: &str, tmpfs: bool, size: Option<u64>, mode: Option<&str>) -> Volume {
        Volume {
            kit: "k".into(),
            path: path.into(),
            tmpfs,
            size,
            mode: mode.map(Into::into),
        }
    }

    /// Creates `volumes` for `sandbox` as a create that works does.
    fn create(root: &Path, sandbox: &str, volumes: &[Volume]) -> Vec<NewVolume> {
        let template = root.join("template");
        std::fs::write(&template, "ext4").unwrap();
        let (_, new) = plan(root, sandbox, volumes).unwrap();
        allocate(&template, &new).unwrap();
        settle(&new, true).unwrap();
        new
    }

    /// tck: dockerd@1/storage-private-and-persistent
    #[test]
    fn the_engine_store_keeps_its_size_and_goes_with_remove_all() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        std::fs::write(root.join("template"), "ext4").unwrap();
        let (mounts, new) = plan_engine(root, "dev", 1 << 30).unwrap();
        let paths: Vec<&str> = mounts.iter().map(|m| m.path.as_str()).collect();
        assert_eq!(paths, ["/var/lib/containerd", "/var/lib/docker"]);
        allocate(&root.join("template"), &new).unwrap();
        settle(&new, true).unwrap();
        // A recreate after the size setting changed.
        let (again, new) = plan_engine(root, "dev", 2 << 30).unwrap();
        assert!(new.is_empty());
        assert_eq!(again, mounts);
        assert_eq!(again[0].size, Some(1 << 30));
        assert!(!plan_engine(root, "other", 1 << 30).unwrap().1.is_empty());

        // A disk deleted by hand is made again, not refused.
        std::fs::remove_file(again[0].disk.as_ref().unwrap()).unwrap();
        assert_eq!(plan_engine(root, "dev", 1 << 30).unwrap().1.len(), 1);

        remove_all(root, "dev").unwrap();
        assert_eq!(plan_engine(root, "dev", 1 << 30).unwrap().1.len(), 2);
    }

    /// tck: volume@1/composition-independent
    /// tck: volume@1/no-cross-name-reattachment
    /// tck: volume@1/undeclared-retained
    #[test]
    fn a_volume_belongs_to_the_sandbox_name_and_path() {
        let d = tempfile::tempdir().unwrap();
        let a = vol("/a", false, Some(1 << 30), None);
        let made = create(d.path(), "Dev", std::slice::from_ref(&a));
        assert_eq!(made[0].disk.metadata().unwrap().len(), 1 << 30);

        // Another path is new; the first is found again under its name in any case.
        let (mounts, new) = plan(d.path(), "dev", &[vol("/a/b", false, None, None), a]).unwrap();
        assert_eq!((new.len(), new[0].path()), (1, "/a/b"));
        let paths: Vec<_> = mounts.iter().map(|m| &*m.path).collect();
        assert_eq!(paths, ["/a", "/a/b"], "parents first");
        let (_, new) = plan(d.path(), "dev2", &[vol("/a", false, None, None)]).unwrap();
        assert_eq!(new.len(), 1);
        // One no kit asks for stays.
        plan(d.path(), "dev", &[]).unwrap();
        assert_eq!(kept(d.path(), Some("DEV")).unwrap().len(), 1);
        assert_eq!(kept(d.path(), Some("dev2")).unwrap().len(), 0);
    }

    /// tck: volume@1/recreate-config-compatible
    #[test]
    fn a_kept_volume_refuses_other_settings() {
        let d = tempfile::tempdir().unwrap();
        create(d.path(), "dev", &[vol("/a", false, Some(5), Some("700"))]);
        for (v, want) in [
            (vol("/a", true, Some(5), Some("700")), "/a has tmpfs false"),
            (vol("/a", false, None, Some("700")), "/a has size 5 bytes"),
            (vol("/a", false, Some(5), None), "/a has mode 700"),
        ] {
            let e = plan(d.path(), "dev", &[v]).unwrap_err().to_string();
            assert!(e.contains(want), "{e}");
        }
    }

    /// tck: volume@1/no-silent-rollback
    /// tck: volume@1/explicit-removal-deletes-storage
    #[test]
    fn a_missing_disk_is_refused_until_its_volume_is_removed() {
        let d = tempfile::tempdir().unwrap();
        let v = [vol("/a", false, None, None)];
        let made = create(d.path(), "dev", &v);
        std::fs::remove_file(&made[0].disk).unwrap();
        let e = plan(d.path(), "dev", &v).unwrap_err().to_string();
        assert!(e.contains("is gone"), "{e}");
        host_mount::remove(&kept(d.path(), None).unwrap()[0]).unwrap();
        assert_eq!(plan(d.path(), "dev", &v).unwrap().1.len(), 1);
    }

    #[test]
    fn a_failed_create_keeps_nothing() {
        let d = tempfile::tempdir().unwrap();
        let v = [vol("/a", false, None, None)];
        let template = d.path().join("template");
        std::fs::write(&template, "ext4").unwrap();
        let (_, new) = plan(d.path(), "dev", &v).unwrap();
        allocate(&template, &new).unwrap();
        settle(&new, false).unwrap();
        assert!(!new[0].disk.exists());
        assert!(kept(d.path(), None).unwrap().is_empty());
    }

    /// Only the parts with data are written, at their own offsets.
    #[test]
    fn the_copy_keeps_offsets() {
        let d = tempfile::tempdir().unwrap();
        let (from, to) = (d.path().join("from"), d.path().join("to"));
        let mut data = vec![0u8; 3 << 20];
        data[2 << 20] = 7;
        std::fs::write(&from, &data).unwrap();
        copy_blank(&from, &to, 4 << 20).unwrap();
        data.resize(4 << 20, 0);
        assert!(std::fs::read(&to).unwrap() == data);
    }
}

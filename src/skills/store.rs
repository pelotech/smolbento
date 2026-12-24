//! The host store: plain skill directories, replaced whole, plus sbx's `sources.json`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use super::valid_name;
use crate::config::{Paths, Symlink, write_atomic};
use crate::util::create_private_dir;

pub struct Store {
    pub dir: PathBuf,
    pub meta: PathBuf,
}

/// sbx's `agent-skills-metadata/sources.json`: where each repository-added skill came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sources {
    pub version: u32,
    pub skills: BTreeMap<String, Source>,
}

impl Default for Sources {
    fn default() -> Self {
        Sources {
            version: 1,
            skills: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub repository: String,
    pub commit: String,
    /// `tree_digest` of the skill as it was installed (ours, not sbx's): tells whether it was
    /// edited since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

impl Store {
    pub fn new(paths: &Paths) -> Store {
        Store {
            dir: paths.skills_store(),
            meta: paths.skills_metadata(),
        }
    }

    /// Creates the store (0700) so it can be mounted while empty.
    pub fn ensure(&self) -> Result<()> {
        create_private_dir(&self.dir)
    }

    /// Valid skill names, sorted. Temp and old directories start with `.` and never list.
    pub fn list(&self) -> Result<Vec<String>> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e).with_context(|| format!("reading {}", self.dir.display())),
        };
        let mut names: Vec<String> = entries
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| valid_name(n))
            .collect();
        names.sort();
        Ok(names)
    }

    pub fn has(&self, name: &str) -> bool {
        valid_name(name) && self.dir.join(name).is_dir()
    }

    /// Copies `src` in as `name`, swapping it in whole: readers see the old tree or the new one.
    pub fn install(&self, name: &str, src: &Path) -> Result<()> {
        if !valid_name(name) {
            bail!("invalid skill name {name:?}");
        }
        self.ensure()?;
        let tmp = tempfile::Builder::new()
            .prefix(&format!(".tmp-{name}-"))
            .tempdir_in(&self.dir)?;
        copy_tree(src, tmp.path())?;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755))?;
        let target = self.dir.join(name);
        let old = self.dir.join(format!(".old-{name}-{}", std::process::id()));
        swap_in(tmp.path(), &target, &old)?;
        // Moved into place: nothing is left for the temporary directory to clean up.
        let _ = tmp.keep();
        Ok(())
    }

    /// Whether `name` changed since `source` was recorded. A skill recorded without a digest (by
    /// an older version) counts as unchanged.
    pub fn is_edited(&self, name: &str, source: &Source) -> Result<bool> {
        match &source.digest {
            Some(d) if self.has(name) => Ok(*d != self.digest(name)?),
            _ => Ok(false),
        }
    }

    pub fn digest(&self, name: &str) -> Result<String> {
        let mut entries = Vec::new();
        list_tree(&self.dir.join(name), "", &mut entries)?;
        entries.sort();
        Ok(crate::util::sha256_digest(entries.join("\n").as_bytes()))
    }

    pub fn remove(&self, name: &str) -> Result<()> {
        if !self.has(name) {
            bail!("skill {name:?} is not installed");
        }
        fs::remove_dir_all(self.dir.join(name))
            .with_context(|| format!("removing {}", self.dir.join(name).display()))
    }

    /// `bento reset`: the store and its metadata.
    pub fn wipe(&self) -> Result<()> {
        for d in [&self.dir, &self.meta] {
            match fs::remove_dir_all(d) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(e).with_context(|| format!("removing {}", d.display()));
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn sources(&self) -> Result<Sources> {
        crate::config::load_json(&self.meta.join("sources.json"))
    }

    /// Loads, changes and saves the sources holding their lock, so concurrent `bento skills`
    /// commands don't drop each other's changes. Not saved when `f` fails.
    pub fn update_sources(&self, f: impl FnOnce(&mut Sources) -> Result<()>) -> Result<()> {
        create_private_dir(&self.meta)?;
        let _lock = crate::config::lock(&self.meta.join("sources.json"))?;
        let mut sources = self.sources()?;
        f(&mut sources)?;
        self.save_sources(&sources)
    }

    fn save_sources(&self, s: &Sources) -> Result<()> {
        let text = serde_json::to_string_pretty(s)? + "\n";
        write_atomic(
            &self.meta.join("sources.json"),
            text.as_bytes(),
            Some(0o600),
            Symlink::Replace,
        )
    }
}

/// Moves `new` to `target`, moving an existing `target` aside to `old` first and removing it after.
/// If `new` can't be moved in, the old tree goes back.
fn swap_in(new: &Path, target: &Path, old: &Path) -> Result<()> {
    let had = target.exists();
    if had {
        fs::rename(target, old).with_context(|| format!("replacing {}", target.display()))?;
    }
    if let Err(e) = fs::rename(new, target) {
        if had {
            let _ = fs::rename(old, target);
        }
        return Err(e).with_context(|| format!("installing {}", target.display()));
    }
    if had {
        fs::remove_dir_all(old).with_context(|| format!("removing {}", old.display()))?;
    }
    Ok(())
}

/// Copies directories and regular files (permission bits kept; setuid, setgid and sticky dropped)
/// from `src` into the existing `dst`.
/// Symlinks and other file types are skipped, as sbx does. A directory gets its mode after its
/// children are in, with owner rwx added, so a read-only source (a Nix store path) copies and the
/// store can still replace and remove the tree.
pub fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    for e in fs::read_dir(src).with_context(|| format!("reading {}", src.display()))? {
        let e = e?;
        let (from, to) = (e.path(), dst.join(e.file_name()));
        let t = e.file_type()?;
        if t.is_dir() {
            fs::create_dir(&to)?;
            copy_tree(&from, &to)?;
            let mode = fs::metadata(&from)?.permissions().mode() & 0o777 | 0o700;
            fs::set_permissions(&to, fs::Permissions::from_mode(mode))?;
        } else if t.is_file() {
            fs::copy(&from, &to).with_context(|| format!("copying {}", from.display()))?;
            let mode = fs::metadata(&from)?.permissions().mode() & 0o777;
            fs::set_permissions(&to, fs::Permissions::from_mode(mode))?;
        }
    }
    Ok(())
}

/// A line per file and symlink under `dir`: its path, whether it's executable, its contents' hash.
/// Leaves out what using or opening a skill creates: `__pycache__` and `.DS_Store`.
fn list_tree(dir: &Path, prefix: &str, out: &mut Vec<String>) -> Result<()> {
    for e in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let e = e?;
        let (path, name) = (e.path(), e.file_name());
        if name == "__pycache__" || name == ".DS_Store" {
            continue;
        }
        let rel = format!("{prefix}/{name:?}");
        let t = e.file_type()?;
        if t.is_dir() {
            list_tree(&path, &rel, out)?;
        } else if t.is_file() {
            let hash = crate::util::sha256_file(&path)
                .with_context(|| format!("reading {}", path.display()))?;
            let exec = e.metadata()?.permissions().mode() & 0o100 != 0;
            out.push(format!("{rel} {exec} {hash}"));
        } else {
            out.push(format!("{rel} other"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let d = tempfile::tempdir().unwrap();
        let s = Store {
            dir: d.path().join("agent-skills"),
            meta: d.path().join("agent-skills-metadata"),
        };
        (d, s)
    }

    /// A copied skill never keeps setuid, setgid or sticky bits.
    #[test]
    fn copy_tree_drops_special_mode_bits() {
        let d = tempfile::tempdir().unwrap();
        let (src, dst) = (d.path().join("src"), d.path().join("dst"));
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("run.sh"), "#!/bin/sh\n").unwrap();
        fs::set_permissions(src.join("run.sh"), fs::Permissions::from_mode(0o4755)).unwrap();
        fs::set_permissions(src.join("sub"), fs::Permissions::from_mode(0o1755)).unwrap();
        fs::create_dir(&dst).unwrap();
        copy_tree(&src, &dst).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&dst.join("run.sh")), 0o755);
        assert_eq!(mode(&dst.join("sub")), 0o755);
    }

    /// A swap that can't put the new tree in puts the old one back.
    #[test]
    fn a_failed_swap_keeps_the_installed_skill() {
        let d = tempfile::tempdir().unwrap();
        let (target, old) = (d.path().join("skill"), d.path().join(".old-skill"));
        fs::create_dir(&target).unwrap();
        fs::write(target.join("SKILL.md"), "old").unwrap();
        let missing = d.path().join("no-such-tree");
        assert!(swap_in(&missing, &target, &old).is_err());
        assert_eq!(fs::read_to_string(target.join("SKILL.md")).unwrap(), "old");
        assert!(!old.exists());
    }

    fn skill(root: &Path, name: &str, body: &str) -> PathBuf {
        let p = root.join(name);
        fs::create_dir_all(p.join("scripts")).unwrap();
        fs::write(p.join("SKILL.md"), body).unwrap();
        fs::write(p.join("scripts/run.sh"), "#!/bin/sh\n").unwrap();
        fs::set_permissions(p.join("scripts/run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn install_lists_and_replaces_whole_trees() {
        let (d, s) = store();
        assert!(s.list().unwrap().is_empty());
        let src = skill(d.path(), "src", "one");
        fs::write(src.join("old.md"), "x").unwrap();
        s.install("beta", &src).unwrap();
        s.install("alpha", &src).unwrap();
        assert_eq!(s.list().unwrap(), ["alpha", "beta"]);
        let mode = fs::metadata(s.dir.join("alpha/scripts/run.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
        assert_eq!(
            fs::metadata(&s.dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // Replacing drops files the new tree doesn't have.
        let src2 = skill(d.path(), "src2", "two");
        s.install("alpha", &src2).unwrap();
        assert_eq!(
            fs::read_to_string(s.dir.join("alpha/SKILL.md")).unwrap(),
            "two"
        );
        assert!(!s.dir.join("alpha/old.md").exists());
        // No temp or old directories left behind, and dot-dirs never list.
        fs::create_dir(s.dir.join(".tmp-x")).unwrap();
        assert_eq!(s.list().unwrap(), ["alpha", "beta"]);
    }

    #[test]
    fn copy_skips_symlinks() {
        let (d, s) = store();
        let src = skill(d.path(), "src", "one");
        std::os::unix::fs::symlink("/etc/passwd", src.join("leak")).unwrap();
        s.install("a", &src).unwrap();
        assert!(fs::symlink_metadata(s.dir.join("a/leak")).is_err());
    }

    #[test]
    fn read_only_source_dirs_install_replace_and_remove() {
        let (d, s) = store();
        let src = skill(d.path(), "src", "one"); // like a Nix store path or read-only checkout
        for p in [src.join("scripts"), src.clone()] {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o555)).unwrap();
        }
        let installed = s.install("a", &src).and_then(|_| s.install("a", &src));
        for p in [src.clone(), src.join("scripts")] {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        installed.unwrap();
        assert_eq!(
            fs::metadata(s.dir.join("a/scripts"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert!(s.dir.join("a/scripts/run.sh").is_file());
        s.remove("a").unwrap();
        assert!(fs::read_dir(&s.dir).unwrap().next().is_none(), "left over");
    }

    #[test]
    fn remove_and_wipe() {
        let (d, s) = store();
        let src = skill(d.path(), "src", "one");
        s.install("a", &src).unwrap();
        s.remove("a").unwrap();
        assert!(!s.has("a"));
        assert!(s.remove("a").is_err());
        s.install("a", &src).unwrap();
        s.update_sources(|_| Ok(())).unwrap();
        s.wipe().unwrap();
        assert!(!s.dir.exists() && !s.meta.exists());
    }

    #[test]
    fn concurrent_updates_keep_every_source() {
        let (_d, s) = store();
        std::thread::scope(|t| {
            for n in 0..8 {
                let s = &s;
                t.spawn(move || {
                    s.update_sources(|now| {
                        // Widens the gap between load and save, where an unlocked update loses.
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        let source = Source {
                            repository: "r".into(),
                            commit: "c".into(),
                            digest: None,
                        };
                        now.skills.insert(format!("s{n}"), source);
                        Ok(())
                    })
                    .unwrap();
                });
            }
        });
        assert_eq!(s.sources().unwrap().skills.len(), 8);
    }

    #[test]
    fn sources_round_trip_in_sbx_format() {
        let (_d, s) = store();
        assert_eq!(s.sources().unwrap(), Sources::default());
        let mut src = Sources::default();
        src.skills.insert(
            "pdf".into(),
            Source {
                repository: "https://github.com/anthropics/skills".into(),
                commit: "ca45".into(),
                digest: None,
            },
        );
        s.update_sources(|now| {
            *now = src.clone();
            Ok(())
        })
        .unwrap();
        let text = fs::read_to_string(s.meta.join("sources.json")).unwrap();
        assert!(
            text.contains(r#""version": 1"#)
                && text.contains(r#""repository": "https://github.com/anthropics/skills""#),
            "{text}"
        );
        assert_eq!(
            fs::metadata(s.meta.join("sources.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(s.sources().unwrap(), src);
    }
}

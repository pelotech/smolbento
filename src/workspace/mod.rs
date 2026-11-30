//! Workspace directories, mounted at the same absolute path inside the sandbox, or at an extra
//! workspace's TARGET.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

pub mod clone;

use crate::smolvm::Mount;

/// Working directory of a sandbox created without a workspace (sbx's choice).
pub const MOUNTLESS_WORKDIR: &str = "/home/agent/workspace";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workspace {
    pub path: PathBuf,
    /// `PATH:TARGET`: where it's mounted in the sandbox, else at `path`.
    pub target: Option<String>,
    pub read_only: bool,
}

/// `PATH[:TARGET][:ro]` as sbx reads it: TARGET is after the last `:/` with something after the
/// `/`, so a relative or empty TARGET is part of the path.
fn split(s: &str) -> (&str, Option<&str>, bool) {
    let (s, read_only) = match s.strip_suffix(":ro") {
        Some(rest) => (rest, true),
        None => (s, false),
    };
    match s.rfind(":/") {
        Some(i) if i > 0 && s.len() > i + 2 => (&s[..i], Some(&s[i + 1..]), read_only),
        _ => (s, None, read_only),
    }
}

impl Workspace {
    /// Parses `PATH[:TARGET][:ro]`, PATH relative to `cwd`.
    pub fn parse(arg: &str, cwd: &Path) -> Result<Workspace> {
        let (raw, target, read_only) = split(arg);
        if let Some(t) = target.filter(|t| t.contains(':')) {
            // smolvm would read the rest as mount options (`:staged`, `:uid=0`).
            bail!("workspace target \"{t}\" must be an absolute container path without ':'");
        }
        let path = cwd
            .join(raw)
            .canonicalize()
            .with_context(|| format!("workspace {raw} does not exist"))?;
        check_dir(&path)?;
        Ok(Workspace {
            path,
            // Normalised (`/opt//d/` is `/opt/d`), so equal guest paths compare equal.
            target: target.map(|t| {
                Path::new(t)
                    .components()
                    .collect::<PathBuf>()
                    .display()
                    .to_string()
            }),
            read_only,
        })
    }

    /// Its path inside the sandbox.
    pub fn guest(&self) -> String {
        self.target
            .clone()
            .unwrap_or_else(|| self.path.display().to_string())
    }

    pub fn mount(&self) -> Mount {
        Mount {
            host: Some(self.path.clone()),
            guest: self.guest(),
            read_only: self.read_only,
        }
    }

    /// Back from `label`.
    pub fn from_label(label: &str) -> Workspace {
        let (path, target, read_only) = split(label);
        Workspace {
            path: path.into(),
            target: target.map(str::to_string),
            read_only,
        }
    }

    /// As stored in the `sbx.workspaces` label: `path[:target][:ro]`.
    pub fn label(&self) -> String {
        let mut out = self.path.display().to_string();
        if let Some(t) = &self.target {
            out.push(':');
            out.push_str(t);
        }
        if self.read_only {
            out.push_str(":ro");
        }
        out
    }
}

fn check_dir(path: &Path) -> Result<()> {
    if !path.is_dir() {
        bail!(
            "workspace {} is a file; smolvm can only mount directories",
            path.display()
        );
    }
    Ok(())
}

/// Parses `--mount HOST:SANDBOX_PATH` into the canonical host directory and the guest path. HOST
/// is relative to `cwd`; SANDBOX_PATH is after the last `:`.
pub fn parse_mount(arg: &str, cwd: &Path) -> Result<(PathBuf, String)> {
    let (host, guest) = match arg.rsplit_once(':') {
        Some((h, g)) if !h.is_empty() && !g.is_empty() => (h, g),
        _ => bail!("--mount \"{arg}\" requires HOST:SANDBOX_PATH\n  try: bento create --help"),
    };
    let abs = cwd.join(host);
    let host = abs
        .canonicalize()
        .ok()
        .with_context(|| format!("HOST \"{}\" does not exist on the host", abs.display()))?;
    check_dir(&host)?;
    Ok((host, guest.to_string()))
}

/// `parse_mount` for each `--mount`; a SANDBOX_PATH is bound once.
pub fn parse_mounts(args: &[String], cwd: &Path) -> Result<Vec<(PathBuf, String)>> {
    let mut mounts: Vec<(PathBuf, String)> = Vec::new();
    for arg in args {
        let (host, guest) = parse_mount(arg, cwd)?;
        if mounts.iter().any(|(_, g)| *g == guest) {
            bail!("--mount {guest} given twice");
        }
        mounts.push((host, guest));
    }
    Ok(mounts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_relative_and_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("docs")).unwrap();

        let w = Workspace::parse(".", &root).unwrap();
        assert_eq!(
            w,
            Workspace {
                path: root.clone(),
                target: None,
                read_only: false
            }
        );

        let w = Workspace::parse("docs:ro", &root).unwrap();
        assert!(w.read_only);
        assert_eq!(w.label(), format!("{}:ro", root.join("docs").display()));
        assert_eq!(Workspace::from_label(&w.label()), w);
        let m = w.mount();
        assert_eq!(m.host.as_deref(), Some(root.join("docs").as_path()));
        assert_eq!(m.guest, root.join("docs").display().to_string());
        assert!(m.read_only);
    }

    #[test]
    fn parses_target_and_ro() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("data")).unwrap();
        let w = Workspace::parse("data:/opt/data:ro", &root).unwrap();
        assert_eq!(w.path, root.join("data"));
        assert_eq!(w.target.as_deref(), Some("/opt/data"));
        assert!(w.read_only);
        assert_eq!(w.mount().guest, "/opt/data");
        assert_eq!(
            w.label(),
            format!("{}:/opt/data:ro", root.join("data").display())
        );
        assert_eq!(Workspace::from_label(&w.label()), w);
        let rw = Workspace::parse("data:/opt/data", &root).unwrap();
        assert!(!rw.read_only);
        assert_eq!(Workspace::from_label(&rw.label()), rw);
    }

    #[test]
    fn a_relative_or_empty_target_is_part_of_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("data:opt")).unwrap();
        let w = Workspace::parse("data:opt", &root).unwrap();
        assert_eq!((w.path, w.target), (root.join("data:opt"), None));
        // `PATH:/` has no target: the whole string names a folder that doesn't exist.
        assert!(Workspace::parse("data:/", &root).is_err());
    }

    #[test]
    fn a_target_with_a_colon_is_refused() {
        // smolvm would read what follows as mount options (`:staged`, `:uid=0`).
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("d")).unwrap();
        for arg in ["d:/opt/x:staged", "d:/opt/x:uid=0:ro"] {
            let e = Workspace::parse(arg, &root).unwrap_err();
            assert!(
                e.to_string()
                    .contains("must be an absolute container path without ':'"),
                "{arg}: {e}"
            );
        }
    }

    #[test]
    fn a_target_is_normalised() {
        // So `/opt/d` and `/opt/d/` are one guest path, and a duplicate is caught.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("d")).unwrap();
        for arg in ["d:/opt/d/", "d:/opt//d", "d:/opt/./d"] {
            let w = Workspace::parse(arg, &root).unwrap();
            assert_eq!(w.target.as_deref(), Some("/opt/d"), "{arg}");
        }
    }

    #[test]
    fn old_labels_read_back() {
        let ws = |path: &str, read_only| Workspace {
            path: path.into(),
            target: None,
            read_only,
        };
        assert_eq!(Workspace::from_label("/a:ro"), ws("/a", true));
        assert_eq!(Workspace::from_label("/a"), ws("/a", false));
    }

    #[test]
    fn rejects_missing_and_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f"), "x").unwrap();
        assert!(
            Workspace::parse("missing", dir.path())
                .unwrap_err()
                .to_string()
                .contains("does not exist")
        );
        assert!(
            Workspace::parse("f", dir.path())
                .unwrap_err()
                .to_string()
                .contains("only mount directories")
        );
    }

    #[test]
    fn parses_a_mount_binding() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("data")).unwrap();
        std::fs::write(root.join("f"), "x").unwrap();
        assert_eq!(
            parse_mount("data:/home/agent/x", &root).unwrap(),
            (root.join("data"), "/home/agent/x".to_string())
        );
        // HOST may hold a `:`; SANDBOX_PATH is after the last one.
        std::fs::create_dir(root.join("a:b")).unwrap();
        assert_eq!(parse_mount("a:b:/x", &root).unwrap().0, root.join("a:b"));
        let err = |arg: &str| format!("{:#}", parse_mount(arg, &root).unwrap_err());
        for arg in ["data", ":/x", "data:"] {
            assert_eq!(
                err(arg),
                format!("--mount \"{arg}\" requires HOST:SANDBOX_PATH\n  try: bento create --help")
            );
        }
        assert_eq!(
            err("missing:/x"),
            format!(
                "HOST \"{}\" does not exist on the host",
                root.join("missing").display()
            )
        );
        assert_eq!(
            err("f:/x"),
            format!(
                "workspace {} is a file; smolvm can only mount directories",
                root.join("f").display()
            )
        );
    }

    #[test]
    fn a_sandbox_path_can_be_bound_once() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse_mounts(&args(&[".:/a", ".:/b"]), &root).unwrap().len(),
            2
        );
        let e = parse_mounts(&args(&[".:/a", ".:/a"]), &root).unwrap_err();
        assert_eq!(e.to_string(), "--mount /a given twice");
    }
}

//! Clone mode, host side: the repo a `--clone` sandbox copies, and its `sandbox-<name>` remote.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use anyhow::{Context, Result, bail};

/// Where the host repo's git dir is mounted, read-only, in a clone sandbox (as sbx).
pub const SOURCE_MOUNT: &str = "/run/sandbox/source";

/// Where clone `n`'s source is mounted read-only: the primary's (0) at `SOURCE_MOUNT`, as sbx;
/// the extra clones' under `/run/sandbox/sources/`.
pub fn source_mount(n: usize) -> String {
    match n {
        0 => SOURCE_MOUNT.into(),
        n => format!("/run/sandbox/sources/{n}"),
    }
}

/// The host repo a clone sandbox is made from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloneSource {
    /// Top of the working tree: the clone's path in the sandbox.
    pub top: PathBuf,
    /// The git common dir (a linked worktree's is the main repo's `.git`), mounted read-only.
    pub git_dir: PathBuf,
}

/// Spawns `program -C repo args`; a missing binary gets its own message.
fn git_output(program: &str, repo: &Path, args: &[&str]) -> Result<Output> {
    Command::new(program)
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => anyhow::anyhow!("clone mode needs git on the host"),
            _ => anyhow::Error::new(e).context("running git"),
        })
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).trim_end().to_string()
}

/// git's first stderr line.
fn first_line(out: &Output) -> String {
    let err = String::from_utf8_lossy(&out.stderr);
    err.lines().next().unwrap_or("failed").to_string()
}

/// Runs host git in `repo`; the error is git's first stderr line.
fn git(repo: &Path, args: &[&str]) -> Result<String> {
    let out = git_output("git", repo, args)?;
    if !out.status.success() {
        bail!("git {}: {}", args.join(" "), first_line(&out));
    }
    Ok(stdout(&out))
}

/// `path`'s repo when `path` is its top folder: what `--clone` clones among the extra workspaces.
/// `None` for a folder without `.git` (not a repo, or inside one); an error for a `.git` git can't
/// read, which must not quietly become a writable mount.
pub fn repo_top(path: &Path) -> Result<Option<CloneSource>> {
    let path = path.canonicalize().unwrap_or_else(|_| path.into());
    if !path.join(".git").exists() {
        return Ok(None);
    }
    let source = source(&path)?;
    Ok((source.top == path).then_some(source))
}

pub fn source(path: &Path) -> Result<CloneSource> {
    source_with("git", path)
}

/// `source` with another git binary. Only git failing means "not a repo"; a spawn error stays.
fn source_with(program: &str, path: &Path) -> Result<CloneSource> {
    let out = git_output(
        program,
        path,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--show-toplevel",
            "--git-common-dir",
        ],
    )?;
    let text = stdout(&out);
    let mut lines = text.lines();
    match (out.status.success(), lines.next(), lines.next()) {
        (true, Some(top), Some(git_dir)) => Ok(CloneSource {
            top: top.into(),
            git_dir: git_dir.into(),
        }),
        _ => bail!(
            "--clone needs a git repository; {} isn't one",
            path.display()
        ),
    }
}

/// Refuses a repo that borrows objects from another one (`git clone --shared` or `--reference`):
/// the sandbox sees only this one, so its clone would fail after the start.
pub fn check_own_objects(source: &CloneSource) -> Result<()> {
    let borrows = Path::new(&source.git_dir).join("objects/info/alternates");
    if std::fs::read(&borrows).is_ok_and(|b| !b.trim_ascii().is_empty()) {
        bail!(
            "--clone: {} borrows objects from another repository, which the sandbox can't see\n  \
             try: git repack -a -d, then delete {}",
            Path::new(&source.top).display(),
            borrows.display()
        );
    }
    Ok(())
}

/// What a linked worktree has checked out. The clone repeats it, as the source's HEAD is the main
/// worktree's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorktreeHead {
    Branch(String),
    /// A detached HEAD's commit.
    Detached(String),
}

/// `None` unless `path` is in a linked worktree.
pub fn worktree_head(path: &Path) -> Result<Option<WorktreeHead>> {
    let out = git(
        path,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--git-dir",
            "--git-common-dir",
        ],
    )?;
    let mut lines = out.lines();
    let (git_dir, common) = (lines.next(), lines.next());
    if git_dir == common {
        return Ok(None);
    }
    if let Ok(branch) = git(path, &["symbolic-ref", "-q", "--short", "HEAD"])
        && !branch.is_empty()
    {
        return Ok(Some(WorktreeHead::Branch(branch)));
    }
    Ok(Some(WorktreeHead::Detached(git(
        path,
        &["rev-parse", "HEAD"],
    )?)))
}

pub fn remote_name(sandbox: &str) -> String {
    format!("sandbox-{sandbox}")
}

pub fn upload_pack_cmd(sandbox: &str) -> String {
    format!("smolbento _upload-pack {sandbox}")
}

/// Whether `sandbox-<name>` exists, and whether smolbento made it.
#[derive(Debug, PartialEq, Eq)]
enum Remote {
    Absent,
    Ours,
    Foreign,
}

fn remote_owner(repo: &Path, sandbox: &str) -> Result<Remote> {
    let remote = remote_name(sandbox);
    if config_get(repo, &format!("remote.{remote}.url"))?.is_none() {
        return Ok(Remote::Absent);
    }
    let pack = config_get(repo, &format!("remote.{remote}.uploadpack"))?.unwrap_or_default();
    Ok(if pack == upload_pack_cmd(sandbox) {
        Remote::Ours
    } else {
        Remote::Foreign
    })
}

/// `git config <key>`: `None` when the key is unset (exit 1); any other failure is an error.
pub(crate) fn config_get(repo: &Path, key: &str) -> Result<Option<String>> {
    let out = git_output("git", repo, &["config", key])?;
    match out.status.code() {
        Some(0) => Ok(Some(stdout(&out))),
        Some(1) => Ok(None),
        _ => bail!("git config {key}: {}", first_line(&out)),
    }
}

pub fn check_remote_free(repo: &Path, sandbox: &str) -> Result<()> {
    if remote_owner(repo, sandbox)? == Remote::Foreign {
        bail!(
            "the repo already has a remote '{}'; rename or remove it first",
            remote_name(sandbox)
        );
    }
    Ok(())
}

/// The remote's placeholder URL path: it names clone `n` (`/sbt/<sandbox>` is the primary's).
fn clone_path(sandbox: &str, n: usize) -> String {
    match n {
        0 => format!("/sbt/{sandbox}"),
        n => format!("/sbt/{sandbox}/{n}"),
    }
}

/// Back from the path git hands `_upload-pack`: the clone it names, if it's this sandbox's.
pub fn clone_index(path: Option<&str>, sandbox: &str) -> Option<usize> {
    let Some(path) = path else { return Some(0) };
    let rest = path.strip_prefix(&clone_path(sandbox, 0))?;
    match rest {
        "" => Some(0),
        _ => rest.strip_prefix('/')?.parse().ok().filter(|n| *n > 0),
    }
}

/// Makes `bento` commands take turns changing REPO's git config: git fails, rather than waits, when
/// two change it at once. Locks the git directory itself, so it leaves no file there.
fn lock_config(repo: &Path) -> Result<std::fs::File> {
    let dir = source(repo)?.git_dir;
    let locked = std::fs::File::open(&dir).and_then(|f| f.lock().map(|()| f));
    locked.with_context(|| format!("locking {}", dir.display()))
}

/// Adds and configures the `sandbox-<name>` remote for clone `n` (0: the primary); `true` when it
/// created it (rather than reusing one an earlier sandbox of this name left).
pub fn add_remote(repo: &Path, sandbox: &str, n: usize) -> Result<bool> {
    let _lock = lock_config(repo)?;
    let remote = remote_name(sandbox);
    let added = remote_owner(repo, sandbox)? == Remote::Absent;
    let url = format!("file://{}", clone_path(sandbox, n));
    if added {
        git(repo, &["remote", "add", &remote, &url])?;
    }
    let configure = || -> Result<()> {
        // A reused remote may be for another clone number now (`run --rm` keeps it).
        git(repo, &["remote", "set-url", &remote, &url])?;
        git(
            repo,
            &[
                "config",
                &format!("remote.{remote}.uploadpack"),
                &upload_pack_cmd(sandbox),
            ],
        )?;
        // Only commits come back: tags the agent makes must not land in the host's refs/tags.
        git(
            repo,
            &["config", &format!("remote.{remote}.tagOpt"), "--no-tags"],
        )?;
        Ok(())
    };
    configure().inspect_err(|_| {
        // Half-configured, it would read as a foreign remote; don't leave it behind.
        if added {
            let _ = git(repo, &["remote", "remove", &remote]);
        }
    })?;
    Ok(added)
}

/// Removes the sandbox's remote if smolbento made it; a foreign one is left alone.
pub fn remove_remote(repo: &Path, sandbox: &str) -> Result<()> {
    let _lock = lock_config(repo)?;
    if remote_owner(repo, sandbox)? == Remote::Ours {
        git(repo, &["remote", "remove", &remote_name(sandbox)])?;
    }
    Ok(())
}

/// A path or `file://` URL: not reachable from the sandbox.
fn is_local(url: &str) -> bool {
    if url.starts_with("file://") {
        return true;
    }
    if url.contains("://") {
        return false;
    }
    // scp-style `[user@]host:path` has no `/` before its `:`.
    url.find(':').is_none_or(|i| url[..i].contains('/'))
}

/// An http(s) URL without `user[:token]@`, so the clone's copied remotes hold no credential.
/// The sandbox can still read the host repo's own config at [`SOURCE_MOUNT`].
fn strip_userinfo(url: &str) -> String {
    if let Some((scheme, rest)) = url.split_once("://")
        && ["http", "https"]
            .iter()
            .any(|s| scheme.eq_ignore_ascii_case(s))
    {
        let end = rest.find('/').unwrap_or(rest.len());
        if let Some(at) = rest[..end].rfind('@') {
            return format!("{scheme}://{}", &rest[at + 1..]);
        }
    }
    url.to_string()
}

/// Every remote's name and URL (`get-url`, so `insteadOf` rewrites apply).
fn remotes(repo: &Path) -> Result<Vec<(String, String)>> {
    git(repo, &["remote"])?
        .lines()
        .map(|name| Ok((name.to_string(), git(repo, &["remote", "get-url", name])?)))
        .collect()
}

/// Remotes whose http(s) URL carries a user name or token, which the sandbox can read in the
/// mounted host config.
pub fn userinfo_remotes(repo: &Path) -> Result<Vec<String>> {
    Ok(remotes(repo)?
        .into_iter()
        .filter(|(_, url)| strip_userinfo(url) != *url)
        .map(|(name, _)| name)
        .collect())
}

pub fn copied_remotes(repo: &Path) -> Result<Vec<(String, String)>> {
    Ok(remotes(repo)?
        .into_iter()
        .filter(|(name, url)| !name.starts_with("sandbox-") && !is_local(url))
        .map(|(name, url)| (name, strip_userinfo(&url)))
        .collect())
}

pub fn fetch(repo: &Path, sandbox: &str) -> Result<()> {
    let status = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args([
            "-c",
            "fetch.fsckObjects=true",
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            &remote_name(sandbox),
        ])
        .status()
        .context("running git")?;
    if !status.success() {
        bail!("git fetch {} failed", remote_name(sandbox));
    }
    fetch_detached(repo, sandbox)
}

/// Fetches the commit the clone has checked out when that's on no branch (a detached HEAD, or a
/// rebase that stopped), as `sandbox-<name>/detached-head`: a plain fetch brings only branches.
fn fetch_detached(repo: &Path, sandbox: &str) -> Result<()> {
    let remote = remote_name(sandbox);
    let head = git(repo, &["ls-remote", "--symref", &remote, "HEAD"])?;
    // On a branch the first line is `ref: refs/heads/…`; without any commit there is none.
    let Some(commit) = head.split_whitespace().next().filter(|w| *w != "ref:") else {
        return Ok(());
    };
    // Fails for a commit this repo doesn't have.
    if git(repo, &["for-each-ref", "--count=1", "--contains", commit])
        .is_ok_and(|refs| !refs.is_empty())
    {
        return Ok(());
    }
    let to = format!("{remote}/detached-head");
    git(
        repo,
        &[
            "-c",
            "fetch.fsckObjects=true",
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            &remote,
            &format!("+HEAD:refs/remotes/{to}"),
        ],
    )?;
    eprintln!("the sandbox had no branch checked out; its last commit is in {to}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testgit::{git, git_config, temp_repo};

    #[test]
    fn source_finds_top_and_git_dir_from_a_subdirectory() {
        let (_d, root) = temp_repo();
        std::fs::create_dir(root.join("sub")).unwrap();
        let s = source(&root.join("sub")).unwrap();
        assert_eq!(
            s,
            CloneSource {
                top: root.clone(),
                git_dir: root.join(".git")
            }
        );
    }

    #[test]
    fn a_repo_that_borrows_objects_is_refused() {
        let (_keep, repo) = temp_repo();
        check_own_objects(&source(&repo).unwrap()).unwrap();
        let shared = repo.parent().unwrap().join("shared");
        let (from, to) = (repo.display().to_string(), shared.display().to_string());
        git(&repo, &["clone", "-q", "--shared", &from, &to]);
        let e = check_own_objects(&source(&shared).unwrap()).unwrap_err();
        assert!(e.to_string().contains("git repack -a -d"), "{e}");
    }

    #[test]
    fn source_rejects_a_plain_directory() {
        let d = tempfile::tempdir().unwrap();
        let err = source(d.path()).unwrap_err().to_string();
        assert!(err.contains("--clone needs a git repository"), "{err}");
    }

    #[test]
    fn source_reports_missing_git_not_a_missing_repo() {
        let d = tempfile::tempdir().unwrap();
        let err = source_with("sbt-no-such-git", d.path())
            .unwrap_err()
            .to_string();
        assert_eq!(err, "clone mode needs git on the host");
    }

    #[test]
    fn linked_worktree_uses_the_main_git_dir_and_its_own_branch() {
        let (d, root) = temp_repo();
        let wt = d.path().canonicalize().unwrap().join("wt");
        git(
            &root,
            &["worktree", "add", "-q", "-b", "feat", wt.to_str().unwrap()],
        );
        let s = source(&wt).unwrap();
        assert_eq!(s.top, wt);
        assert_eq!(s.git_dir, root.join(".git"));
        assert_eq!(
            worktree_head(&wt).unwrap(),
            Some(WorktreeHead::Branch("feat".into()))
        );
        assert_eq!(worktree_head(&root).unwrap(), None);
    }

    #[test]
    fn a_detached_linked_worktree_names_its_commit() {
        let (d, root) = temp_repo();
        let base = git_output("git", &root, &["rev-parse", "HEAD"]).unwrap();
        let base = stdout(&base);
        let wt = d.path().canonicalize().unwrap().join("wt");
        git(
            &root,
            &["worktree", "add", "-q", "--detach", wt.to_str().unwrap()],
        );
        assert_eq!(
            worktree_head(&wt).unwrap(),
            Some(WorktreeHead::Detached(base))
        );
    }

    #[test]
    fn remote_urls_name_the_clone() {
        let (_d, root) = temp_repo();
        add_remote(&root, "box", 2).unwrap();
        assert_eq!(
            git_config(&root, "remote.sandbox-box.url"),
            "file:///sbt/box/2"
        );
        assert_eq!(clone_index(Some("/sbt/box/2"), "box"), Some(2));
        assert_eq!(clone_index(Some("/sbt/box"), "box"), Some(0));
        assert_eq!(clone_index(None, "box"), Some(0));
        assert_eq!(clone_index(Some("/elsewhere"), "box"), None);
        assert_eq!(clone_index(Some("/sbt/other/1"), "box"), None);
    }

    #[test]
    fn a_reused_remote_names_the_clone_it_is_now_for() {
        // `run --rm` keeps the remote; the next sandbox of that name may clone it as another `n`.
        let (_d, root) = temp_repo();
        add_remote(&root, "box", 1).unwrap();
        assert!(!add_remote(&root, "box", 2).unwrap(), "reused");
        assert_eq!(
            git_config(&root, "remote.sandbox-box.url"),
            "file:///sbt/box/2"
        );
    }

    #[test]
    fn remote_add_check_and_remove() {
        let (_d, root) = temp_repo();
        check_remote_free(&root, "box").unwrap();
        assert!(add_remote(&root, "box", 0).unwrap(), "created");
        let get = |k: &str| git_config(&root, k);
        assert_eq!(get("remote.sandbox-box.url"), "file:///sbt/box");
        assert_eq!(
            get("remote.sandbox-box.uploadpack"),
            "smolbento _upload-pack box"
        );
        assert_eq!(get("remote.sandbox-box.tagopt"), "--no-tags");
        assert_eq!(
            get("remote.sandbox-box.fetch"),
            "+refs/heads/*:refs/remotes/sandbox-box/*"
        );
        // Ours: a re-create may reuse it.
        assert_eq!(remote_owner(&root, "box").unwrap(), Remote::Ours);
        check_remote_free(&root, "box").unwrap();
        assert!(!add_remote(&root, "box", 0).unwrap(), "reused");
        remove_remote(&root, "box").unwrap();
        assert_eq!(get("remote.sandbox-box.url"), "");
        // Foreign: refused, and never removed.
        git(
            &root,
            &["remote", "add", "sandbox-box", "https://example.com/x.git"],
        );
        let err = check_remote_free(&root, "box").unwrap_err().to_string();
        assert!(err.contains("sandbox-box"), "{err}");
        remove_remote(&root, "box").unwrap();
        assert_eq!(get("remote.sandbox-box.url"), "https://example.com/x.git");
        assert_eq!(remote_owner(&root, "box").unwrap(), Remote::Foreign);
        // A missing repo is an error; rm and create rollback ignore it.
        assert!(remove_remote(Path::new("/nonexistent/repo"), "box").is_err());
    }

    #[test]
    fn copied_remotes_skip_local_and_strip_http_userinfo() {
        let (_d, root) = temp_repo();
        git(
            &root,
            &[
                "remote",
                "add",
                "origin",
                "https://u:tok@github.com/o/r.git",
            ],
        );
        git(&root, &["remote", "add", "up", "git@github.com:o/r.git"]);
        git(&root, &["remote", "add", "ssh", "ssh://git@host/r.git"]);
        git(&root, &["remote", "add", "path", "/srv/r.git"]);
        git(&root, &["remote", "add", "file", "file:///srv/r.git"]);
        add_remote(&root, "box", 0).unwrap();
        let mut got = copied_remotes(&root).unwrap();
        got.sort();
        assert_eq!(
            got,
            vec![
                ("origin".into(), "https://github.com/o/r.git".into()),
                ("ssh".into(), "ssh://git@host/r.git".into()),
                ("up".into(), "git@github.com:o/r.git".into()),
            ]
        );
    }

    #[test]
    fn is_local_classifies_urls() {
        assert!(is_local("/srv/r.git"));
        assert!(is_local("../r.git"));
        assert!(is_local("file:///srv/r.git"));
        assert!(!is_local("https://host/x"));
        assert!(!is_local("ssh://git@host/r.git"));
        assert!(!is_local("git@github.com:o/r.git"));
        assert!(!is_local("host:path"));
    }

    #[test]
    fn strip_userinfo_edge_cases() {
        assert_eq!(strip_userinfo("https://host/x"), "https://host/x");
        assert_eq!(strip_userinfo("http://u@h:8080/x"), "http://h:8080/x");
        assert_eq!(strip_userinfo("https://u:t@h"), "https://h");
        assert_eq!(strip_userinfo("https://h/a@b"), "https://h/a@b");
        assert_eq!(strip_userinfo("ssh://git@h/x"), "ssh://git@h/x");
        assert_eq!(strip_userinfo("HTTPS://u:t@h/x"), "HTTPS://h/x");
        assert_eq!(strip_userinfo("Http://u@h/x"), "Http://h/x");
    }

    #[test]
    fn userinfo_remotes_names_the_remotes_with_credentials() {
        let (_d, root) = temp_repo();
        git(
            &root,
            &["remote", "add", "origin", "https://u:tok@h/o/r.git"],
        );
        git(&root, &["remote", "add", "up", "https://h/o/r.git"]);
        git(&root, &["remote", "add", "ssh", "ssh://git@h/r.git"]);
        assert_eq!(userinfo_remotes(&root).unwrap(), vec!["origin"]);
    }

    #[test]
    fn source_passes_other_spawn_errors_through() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let prog = d.path().join("not-executable");
        std::fs::write(&prog, "").unwrap();
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = format!(
            "{:#}",
            source_with(prog.to_str().unwrap(), d.path()).unwrap_err()
        );
        assert!(err.contains("running git"), "{err}");
        assert!(!err.contains("isn't one"), "{err}");
    }

    #[test]
    fn remote_owner_errors_when_config_cannot_be_read() {
        let d = tempfile::tempdir().unwrap();
        let gone = d.path().join("gone");
        let err = check_remote_free(&gone, "box").unwrap_err().to_string();
        assert!(err.contains("git config"), "{err}");
        assert!(add_remote(&gone, "box", 0).is_err());
        // An unset key is still just absent.
        let (_d, root) = temp_repo();
        assert_eq!(remote_owner(&root, "box").unwrap(), Remote::Absent);
    }

    #[test]
    fn remotes_added_and_removed_at_once_all_succeed() {
        let (_d, root) = temp_repo();
        let each = |f: &(dyn Fn(&str) + Sync)| {
            std::thread::scope(|s| {
                for n in ["a", "b", "c", "d", "e", "f"] {
                    s.spawn(move || f(n));
                }
            });
        };
        each(&|n| assert!(add_remote(&root, n, 0).unwrap()));
        each(&|n| remove_remote(&root, n).unwrap());
    }

    #[test]
    fn add_remote_removes_the_remote_it_added_when_configuring_fails() {
        let (_d, root) = temp_repo();
        // Two uploadpack values make the later `git config` overwrite fail.
        git(
            &root,
            &["config", "--add", "remote.sandbox-box.uploadpack", "a"],
        );
        git(
            &root,
            &["config", "--add", "remote.sandbox-box.uploadpack", "b"],
        );
        assert!(add_remote(&root, "box", 0).is_err());
        assert_eq!(
            git_config(&root, "remote.sandbox-box.url"),
            "",
            "the half-added remote was left"
        );
    }

    #[test]
    fn fetch_brings_a_commit_that_is_on_no_branch() {
        let (_d, root) = temp_repo();
        let d = tempfile::tempdir().unwrap();
        let clone = d.path().join("c");
        let (from, to) = (root.to_str().unwrap(), clone.to_str().unwrap());
        git(&root, &["clone", "-q", from, to]);
        git(&root, &["remote", "add", "sandbox-box", to]);
        let fetched = "refs/remotes/sandbox-box/detached-head";
        let has = || super::git(&root, &["rev-parse", "-q", "--verify", fetched]).ok();

        fetch(&root, "box").unwrap();
        assert_eq!(has(), None, "on a branch");
        git(&clone, &["checkout", "-q", "--detach"]);
        fetch(&root, "box").unwrap();
        assert_eq!(has(), None, "a commit the repo has");
        for (key, value) in [
            ("user.name", "t"),
            ("user.email", "t@t"),
            ("commit.gpgsign", "false"),
        ] {
            git(&clone, &["config", key, value]);
        }
        git(&clone, &["commit", "-q", "--allow-empty", "-m", "agent"]);
        fetch(&root, "box").unwrap();
        let head = super::git(&clone, &["rev-parse", "HEAD"]).unwrap();
        assert_eq!(has(), Some(head));
    }

    #[test]
    fn fetch_errors_on_a_missing_remote() {
        let (_d, root) = temp_repo();
        let err = fetch(&root, "box").unwrap_err().to_string();
        assert!(err.contains("sandbox-box"), "{err}");
    }
}

//! `_upload-pack`: the fetch side of a clone sandbox's `sandbox-<name>` remote. git runs it with
//! the pack protocol on stdin/stdout, so nothing else may reach stdout and nothing may prompt.

use anyhow::{Result, bail};

use super::Ctx;
use crate::provision;
use crate::sandbox::{self, session};
use crate::smolvm::{ExecSpec, Runner};
use crate::workspace::clone;

pub fn run<R: Runner>(ctx: &mut Ctx<R>, sandbox: &str, path: Option<&str>) -> Result<i32> {
    // stdin is git's pipe, but never ask (ensure_policy prompts on stdout).
    ctx.stdin_tty = false;
    let mut sb = sandbox::get(&ctx.vm, sandbox)?;
    if sb.meta.clone_repo.is_none() {
        bail!("sandbox '{sandbox}' isn't a clone sandbox");
    }
    // Only one of its own clones, whatever a host repo's remote URL says.
    let n = clone::clone_index(path, sandbox);
    let Some(dir) = n.and_then(|n| sb.meta.cloned_repos().get(n).map(|c| c.dir.clone())) else {
        bail!(
            "sandbox '{sandbox}' has no clone {}",
            path.unwrap_or_default()
        );
    };
    let was_stopped = !sb.is_running();
    let sessions = ctx.paths.sessions();
    // Registered while git runs, so a concurrent `_upload-pack` won't stop the sandbox under it.
    let live = session::Session::register(&sessions, sb.name())?;
    provision::ensure_running(ctx, &mut sb)?;
    let env = ctx
        .env
        .get("GIT_PROTOCOL")
        .map(|p| ("GIT_PROTOCOL".to_string(), p.clone()));
    let code = ctx.vm.exec(&ExecSpec {
        name: sb.machine.clone(),
        // The clone's owner (clone_step): the user part of the session user.
        user: Some(
            sandbox::labels::split_user(sb.meta.rec.session_user())
                .0
                .into(),
        ),
        env: env.into_iter().collect(),
        interactive: true,
        cmd: vec!["git-upload-pack".into(), dir],
        ..Default::default()
    });
    // Our own session must not keep the sandbox running.
    drop(live);
    // Re-stop a sandbox this command started even when the exec failed.
    if was_stopped
        && session::idle(&sessions, sb.name())
        && let Err(e) = ctx.vm.stop(&sb.machine)
    {
        crate::warning!("stopping sandbox {}: {e:#}", sb.name());
    }
    code
}

#[cfg(test)]
mod tests {
    use crate::sandbox::session;
    use crate::testutil::{TestEnv, test_env};

    fn clone_sandbox(t: &TestEnv, state: &str) {
        t.sandbox(
            "box",
            state,
            &[
                ("sbx.agent", "shell"),
                ("sbx.workspaces", r#"["/w/r"]"#),
                ("sbx.clone", "/w/r"),
            ],
        );
    }

    /// A live session of another process (this test's parent), as a concurrent `_upload-pack`.
    fn other_session(t: &TestEnv) {
        let dir = t.ctx.paths.sessions().join("box");
        std::fs::create_dir_all(&dir).unwrap();
        let pid = std::os::unix::process::parent_id();
        std::fs::write(dir.join(pid.to_string()), b"").unwrap();
    }

    /// Whether smolvm got a `machine <cmd>` call.
    fn called(t: &TestEnv, cmd: &str) -> bool {
        t.calls().iter().any(|l| l.contains(cmd))
    }

    fn stopped(t: &TestEnv) -> bool {
        called(t, "machine stop")
    }

    #[test]
    fn pipes_git_upload_pack_with_the_protocol() {
        let mut t = test_env(&[("GIT_PROTOCOL", "version=2")]);
        clone_sandbox(&t, "running");
        t.runner().interactive_exit(0);
        assert_eq!(t.sbt(&["_upload-pack", "box", "/sbt/box"]).unwrap(), 0);
        let calls = t.runner().interactive_calls();
        assert_eq!(
            calls,
            vec![vec![
                "machine",
                "exec",
                "--name",
                "sbx-box",
                "-u",
                "agent",
                "-e",
                "GIT_PROTOCOL=version=2",
                "-i",
                "--",
                "git-upload-pack",
                "/w/r",
            ]]
        );
        assert!(!stopped(&t));
    }

    /// `clone_sandbox` with a second repo cloned at `/w/web` (remote `file:///sbt/box/1`).
    fn two_repo_sandbox(t: &TestEnv) {
        t.sandbox(
            "box",
            "running",
            &[
                ("sbx.agent", "shell"),
                ("sbx.workspaces", r#"["/w/r","/w/web"]"#),
                ("sbx.clone", "/w/r"),
                ("sbx.clones", r#"[{"top":"/w/web","dir":"/w/web"}]"#),
            ],
        );
    }

    #[test]
    fn upload_pack_serves_an_extra_clone() {
        let mut t = test_env(&[]);
        two_repo_sandbox(&t);
        t.runner().interactive_exit(0);
        t.sbt(&["_upload-pack", "box", "/sbt/box/1"]).unwrap();
        let call = &t.runner().interactive_calls()[0];
        assert_eq!(call.last().map(String::as_str), Some("/w/web"), "{call:?}");
    }

    #[test]
    fn upload_pack_refuses_an_unknown_clone() {
        let mut t = test_env(&[]);
        two_repo_sandbox(&t);
        for path in ["/sbt/box/9", "/elsewhere"] {
            let err = t.sbt_err(&["_upload-pack", "box", path]);
            assert!(err.contains("has no clone"), "{path}: {err}");
        }
        assert!(t.runner().interactive_calls().is_empty());
    }

    /// The clone belongs to the session user (a workload image's own), who runs the fetch too.
    #[test]
    fn runs_as_the_session_user() {
        let mut t = test_env(&[]);
        t.sandbox(
            "box",
            "running",
            &[
                ("sbx.agent", "shell"),
                ("sbx.workspaces", r#"["/w/r"]"#),
                ("sbx.clone", "/w/r"),
                ("sbx.user", "somebody:1001"),
            ],
        );
        t.runner().interactive_exit(0);
        t.sbt(&["_upload-pack", "box"]).unwrap();
        let call = &t.runner().interactive_calls()[0];
        assert!(call.windows(2).any(|w| w == ["-u", "somebody"]), "{call:?}");
    }

    #[test]
    fn starts_a_stopped_sandbox_and_stops_it_again() {
        let mut t = test_env(&[]);
        // Later registrations win: the catch-all goes first.
        t.runner().ok(&["machine"], "");
        clone_sandbox(&t, "stopped");
        t.runner().interactive_exit(0);
        t.sbt(&["_upload-pack", "box", "/sbt/box"]).unwrap();
        let lines = t.calls();
        let start = lines
            .iter()
            .position(|l| l.contains("machine start"))
            .expect("started");
        let stop = lines
            .iter()
            .position(|l| l.contains("machine stop"))
            .expect("stopped");
        assert!(start < stop, "{lines:?}");
    }

    #[test]
    fn stops_it_again_when_the_exec_fails() {
        let mut t = test_env(&[]);
        t.runner().ok(&["machine"], "");
        clone_sandbox(&t, "stopped");
        t.runner().interactive_fail("spawning smolvm: busy");
        let err = t.sbt_err(&["_upload-pack", "box"]);
        assert!(err.contains("spawning smolvm"), "{err}");
        assert_eq!(t.calls().last().unwrap(), "machine stop -n sbx-box");
    }

    #[test]
    fn overlapping_calls_leave_the_stop_to_the_last_one() {
        let mut t = test_env(&[]);
        t.runner().ok(&["machine"], "");
        clone_sandbox(&t, "stopped");
        t.runner().interactive_exit(0);
        // Another `_upload-pack` is mid-fetch: it registered its session before this one started.
        other_session(&t);
        t.sbt(&["_upload-pack", "box"]).unwrap();
        assert!(!stopped(&t));
        // Only the other session is left; ours is gone.
        assert_eq!(session::live_sessions(&t.ctx.paths.sessions(), "box"), 1);
        // Once it's done, the next call stops the sandbox it started.
        session::clear(&t.ctx.paths.sessions(), "box");
        t.sbt(&["_upload-pack", "box"]).unwrap();
        assert!(stopped(&t));
    }

    #[test]
    fn a_detached_session_suppresses_the_stop() {
        let mut t = test_env(&[]);
        t.runner().ok(&["machine"], "");
        clone_sandbox(&t, "stopped");
        t.runner().interactive_exit(0);
        session::mark_detached(&t.ctx.paths.sessions(), "box").unwrap();
        t.sbt(&["_upload-pack", "box"]).unwrap();
        assert!(!stopped(&t));
    }

    #[test]
    fn returns_a_non_zero_upload_pack_exit() {
        let mut t = test_env(&[]);
        clone_sandbox(&t, "running");
        t.runner().interactive_exit(3);
        assert_eq!(t.sbt(&["_upload-pack", "box"]).unwrap(), 3);
    }

    #[test]
    fn passes_no_env_without_a_git_protocol() {
        let mut t = test_env(&[]);
        clone_sandbox(&t, "running");
        t.runner().interactive_exit(0);
        t.sbt(&["_upload-pack", "box"]).unwrap();
        let calls = t.runner().interactive_calls();
        assert!(!calls[0].contains(&"-e".to_string()), "{calls:?}");
    }

    #[test]
    fn never_prompts_for_a_policy_even_on_a_terminal() {
        let mut t = test_env(&[]);
        std::fs::remove_file(t.ctx.paths.policy_file()).unwrap();
        t.ctx.stdin_tty = true;
        clone_sandbox(&t, "stopped");
        let err = t.sbt_err(&["_upload-pack", "box"]);
        assert!(err.contains("bento policy init"), "{err}");
        assert!(t.runner().interactive_calls().is_empty());
        assert!(!called(&t, "machine start"));
    }

    #[test]
    fn refuses_a_sandbox_that_isnt_a_clone() {
        let mut t = test_env(&[]);
        t.machine(
            "sbx-box",
            "running",
            &[("sbx.name", "box"), ("sbx.workspaces", r#"["/w/r"]"#)],
        );
        let err = t.sbt_err(&["_upload-pack", "box"]);
        assert!(err.contains("isn't a clone sandbox"), "{err}");
    }
}

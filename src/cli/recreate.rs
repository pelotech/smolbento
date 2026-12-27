//! `bento recreate`: deletes a sandbox and creates it again from the command that created it, which
//! its `sbx.create` label keeps.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::Parser;

use super::lifecycle::{check_no_forks, create_reported};
use super::progress::Progress;
use super::request::{check_kit_args, kit_target};
use super::{Cli, Cmd, Ctx, RecreateArgs, SandboxOpts, confirm};
use crate::sandbox::{self, labels::Created};
use crate::smolvm::Runner;
use crate::util::shell_word;

/// The targets and options of a `create` or `run` command line, and whether it's a `run`.
pub(super) fn parse(args: &[String]) -> Option<(Vec<String>, SandboxOpts, bool)> {
    let argv = std::iter::once("bento").chain(args.iter().map(String::as_str));
    match Cli::try_parse_from(argv).ok()?.command? {
        Cmd::Create(a) => Some((a.targets, a.opts, false)),
        Cmd::Run(a) => Some((a.targets, a.opts, true)),
        _ => None,
    }
}

/// This command as `recreate` repeats it for the sandbox `name`; none for `env create`, whose file
/// describes the sandbox.
pub(super) fn created<R: Runner>(ctx: &Ctx<R>, name: &str) -> Option<Created> {
    let (_, opts, run) = parse(&ctx.args)?;
    let mut created = Created {
        cwd: ctx.cwd.to_str()?.to_string(),
        args: ctx.args.clone(),
    };
    // What the agent was asked isn't part of the sandbox.
    if run && let Some(end) = created.args.iter().position(|a| a == "--") {
        created.args.truncate(end);
    }
    if opts.name.is_none() {
        created.add_flags(["--name".into(), name.into()]);
    }
    Some(created)
}

pub fn run<R: Runner>(ctx: &mut Ctx<R>, a: &RecreateArgs) -> Result<i32> {
    let all = sandbox::list(&ctx.vm)?;
    let sb = sandbox::pick(&all, &a.sandbox)?;
    let name = sb.name();
    if sb.meta.fork_of.is_some() {
        bail!("{name} is a fork, which can't be recreated; fork its parent again");
    }
    check_no_forks(sb, &all, &[name])?;
    if sb.meta.clones_unreadable || !sb.meta.cloned_repos().is_empty() {
        bail!(
            "{name} was created with --clone, and recreating it would lose the work in its clone; \
             save the work, then `bento rm` it and create it again"
        );
    }
    let Some(mut created) = sb.meta.rec.create.clone() else {
        bail!(
            "{name} doesn't record how it was created (it's from an environment file or an older \
             bento); `bento rm` it and create it again"
        );
    };
    // Paths given now are relative to here, the recorded ones to where it was created.
    let here = |p: &str| ctx.cwd.join(p).display().to_string();
    let mut flags = Vec::new();
    for k in &a.kit {
        let local = crate::kits::load::local_path(ctx, k, crate::kits::load::Position::Kit)?;
        let kit = local.map_or(k.clone(), |p| p.display().to_string());
        flags.extend(["--kit".into(), kit]);
    }
    for v in &a.kit_args.kit_arg {
        flags.extend(["--kit-arg".into(), v.clone()]);
    }
    if !a.reject_capability.is_empty() {
        created.remove_flag("--reject-capability");
    }
    for t in a.reject_capability.iter().filter(|t| *t != "none") {
        flags.extend(["--reject-capability".into(), t.clone()]);
    }
    for f in &a.kit_args.kit_args_file {
        flags.extend(["--kit-args-file".into(), here(&f.display().to_string())]);
    }
    created.add_flags(flags);
    let (targets, opts, run) = parse(&created.args)
        .with_context(|| format!("this bento can't read how {name} was created"))?;

    let running = if sb.is_running() {
        " It's running."
    } else {
        ""
    };
    let question = format!(
        "Recreate {name}?{running} Everything inside it is lost, and so are ports and folders \
         added since it was created. Folders on this computer stay."
    );
    confirm(ctx, &question, a.force)?;

    std::env::set_current_dir(&created.cwd)
        .with_context(|| format!("{name} was created in {}", created.cwd))?;
    ctx.cwd = PathBuf::from(&created.cwd);
    ctx.args = created.args;
    check_kit_args(&targets, &opts)?;
    let (mut req, workload) = kit_target(ctx, &targets, &opts, run)?;
    req.rec.id = sb.meta.rec.id.clone();
    req.rec.git_identity = sb.meta.rec.git_identity.clone();
    let p = Progress::for_ctx(ctx, a.no_progress);
    let made = create_reported(ctx, &p, &mut req, workload, &opts, Some(sb));
    if made.is_err() && matches!(sandbox::find(&ctx.vm, name), Ok(None)) {
        let words: Vec<String> = ctx.args.iter().map(|w| shell_word(w)).collect();
        let dir = shell_word(&ctx.cwd.display().to_string());
        return made.map(|_| 0).with_context(|| {
            format!(
                "{name} was deleted, but creating it again failed; to retry: cd {dir} && bento {}",
                words.join(" ")
            )
        });
    }
    made?;
    p.finish(&format!("Recreated sandbox {name}"));
    p.hint(&format!("bento run --name {name}"));
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::*;

    /// `claude-proj` as `labels` record it, stopped and the only sandbox.
    fn existing(t: &TestEnv, labels: &[(&str, &str)]) {
        let ws = workspaces_label(&[&t.ctx.cwd.display().to_string()]);
        let mut all = vec![("sbx.agent", "claude"), ("sbx.workspaces", &*ws)];
        all.extend(labels);
        t.sandboxes(&[("claude-proj", "stopped", &all)]);
    }

    fn created_label(t: &TestEnv, args: &[&str]) -> String {
        let cwd = t.ctx.cwd.display().to_string();
        let args = args.iter().map(|a| a.to_string()).collect();
        serde_json::to_string(&Created { cwd, args }).unwrap()
    }

    /// The name is recorded even when it was picked, and the agent's arguments aren't.
    #[test]
    fn records_the_command_that_created_it() {
        let t = |args: &[&str]| {
            let mut t = kit_env();
            t.ctx.args = args.iter().map(|a| a.to_string()).collect();
            created(&t.ctx, "claude-proj").map(|c| c.args.join(" "))
        };
        assert_eq!(
            t(&["-D", "run", "claude", ".", "--cpus", "2", "--", "fix it"]).unwrap(),
            "-D run claude . --cpus 2 --name claude-proj"
        );
        assert_eq!(
            t(&["create", "--name=claude-proj", "claude"]).unwrap(),
            "create --name=claude-proj claude"
        );
        assert_eq!(t(&["env", "create"]), None);
    }

    /// The old machine goes once the kits are loaded, and the new one keeps what is the sandbox's
    /// own: its id and git identity (tck: git-identity@1/pinned-selection), and its policy rules.
    #[test]
    fn deletes_and_creates_the_same_sandbox() {
        let mut t = kit_env();
        let label = created_label(
            &t,
            &[
                "create",
                "--name",
                "claude-proj",
                "claude",
                ".",
                "--cpus",
                "3",
            ],
        );
        existing(
            &t,
            &[
                ("sbx.create", &label),
                ("sbx.id", "old-id"),
                ("sbx.git-identity", r#"["Ada","ada@x.org"]"#),
            ],
        );
        t.sbt(&[
            "policy",
            "deny",
            "network",
            "--sandbox",
            "claude-proj",
            "bad.example",
        ])
        .unwrap();
        t.sbt(&["recreate", "claude-proj", "-f"]).unwrap();
        let calls = t.calls();
        let at = |p: &str| calls.iter().position(|c| c.starts_with(p)).unwrap();
        assert!(at("machine delete") < at("machine create"), "{calls:#?}");
        let create = t.create_line();
        for want in [
            "--cpus 3",
            "--label sbx.id=old-id",
            r#"--label sbx.git-identity=["Ada","ada@x.org"]"#,
            &format!("--label sbx.create={label}"),
        ] {
            assert!(create.contains(want), "{want}: {create}");
        }
        let policy = std::fs::read_to_string(t.ctx.paths.policy_file()).unwrap();
        assert!(policy.contains("bad.example"), "{policy}");
    }

    /// Kits given now go after the recorded ones, with paths that still work from where it was
    /// created: `net` is a folder here, not a registry name.
    #[test]
    fn added_kits_are_recorded_last_by_path() {
        let mut t = kit_env();
        let kit = |name: &str| {
            let k = format!(
                r#"{{"schemaVersion":"3","kind":"mixin","name":"{name}","capabilities":[]}}"#
            );
            v3_kit(&t, name, &k, &[]);
            t.ctx.cwd.join(name).canonicalize().unwrap()
        };
        let (base, net) = (kit("base"), kit("net"));
        let base = base.to_str().unwrap();
        let args = [
            "create",
            "--name",
            "claude-proj",
            "claude",
            ".",
            "--kit",
            base,
        ];
        let label = created_label(&t, &args);
        existing(&t, &[("sbx.create", &label)]);
        t.sbt(&["recreate", "claude-proj", "-f", "--kit", "net"])
            .unwrap();
        let mut want = args.to_vec();
        want.extend(["--kit", net.to_str().unwrap()]);
        let want = created_label(&t, &want);
        let create = t.create_line();
        assert!(
            create.contains(&format!("--label sbx.create={want}")),
            "{create}"
        );
    }

    /// `--reject-capability` given to `recreate` replaces the recorded ones; without it they're
    /// repeated (tck: SPEC-v3 §7.1.1/lifetime).
    #[test]
    fn rejected_capabilities_are_repeated_or_replaced() {
        let head = ["create", "--name", "claude-proj", "claude", "."];
        let recorded = [
            "--reject-capability",
            "volume@1",
            "--reject-capability=kvm@1",
        ];
        for (given, want) in [
            (&[][..], &recorded[..]),
            (&["--reject-capability", "none"][..], &[][..]),
            (
                &["--reject-capability", "fuse@1"][..],
                &["--reject-capability", "fuse@1"][..],
            ),
        ] {
            let mut t = kit_env();
            let label = created_label(&t, &[&head[..], &recorded[..]].concat());
            existing(&t, &[("sbx.create", &label)]);
            t.sbt(&[&["recreate", "claude-proj", "-f"][..], given].concat())
                .unwrap();
            let want = created_label(&t, &[&head[..], want].concat());
            let create = t.create_line();
            assert!(
                create.contains(&format!("--label sbx.create={want}")),
                "{create}"
            );
        }
    }

    /// A bare type is Docker's, and anything that isn't a type is refused: a typo must not leave
    /// the capability on. The volume would need smolvm's blank disk, which this home lacks.
    /// tck: SPEC-v3 §7.1.1/atomic-selection
    #[test]
    fn a_bare_type_is_dockers_and_what_is_not_a_type_is_refused() {
        let kit = r#"{"schemaVersion":"3","kind":"mixin","name":"vol","capabilities":[
            {"type":"com.docker.sandbox/volume@1","optional":true,"config":{"path":"/data"}}]}"#;
        let create = |reject: &str| {
            let mut t = kit_env();
            v3_kit(&t, "vol", kit, &[]);
            let dir = t.ctx.cwd.join("vol").canonicalize().unwrap();
            let args = ["create", "--name", "claude-proj", "claude", ".", "--kit"];
            let label = created_label(&t, &[&args[..], &[dir.to_str().unwrap()]].concat());
            existing(&t, &[("sbx.create", &label)]);
            t.sbt(&[
                "recreate",
                "claude-proj",
                "-f",
                "--reject-capability",
                reject,
            ])
            .map(|_| t.create_line())
        };
        let line = create("volume@1").unwrap();
        assert!(!line.contains("--disk"), "{line}");
        assert!(line.contains(r#""skipped":[0]"#), "{line}");
        let err = create("volume").unwrap_err();
        assert_eq!(
            err.to_string(),
            "--reject-capability \"volume\" isn't a capability type, such as volume@1"
        );
    }

    /// A kit's clipboard is granted where there is one to give: a clipboard directory, or a
    /// host with a display. Over SSH there is neither, and a required request is refused.
    /// tck: clipboard@1/required-unsatisfiable-refused
    #[test]
    fn a_kits_clipboard_is_granted_only_where_there_is_one() {
        let kit = r#"{"schemaVersion":"3","kind":"mixin","name":"clip","capabilities":[
            {"type":"com.docker.sandbox/clipboard@1","config":{"read":["image/*"]}}]}"#;
        let recreate = |dir: Option<&str>| {
            let mut t = kit_env();
            v3_kit(&t, "clip", kit, &[]);
            let args = [
                "create",
                "--name",
                "claude-proj",
                "claude",
                ".",
                "--kit",
                "./clip",
            ];
            let label = created_label(&t, &args);
            existing(&t, &[("sbx.create", &label)]);
            (t.ctx.env).insert("SSH_CONNECTION".into(), "10.0.0.1 22 10.0.0.2 22".into());
            (t.ctx.env).remove("DISPLAY");
            (t.ctx.env).remove("WAYLAND_DISPLAY");
            if let Some(dir) = dir {
                (t.ctx.env).insert("SMOLBENTO_CLIPBOARD_DIR".into(), dir.into());
            }
            t.sbt(&["recreate", "claude-proj", "-f"])
                .map(|_| t.create_line())
        };
        let line = recreate(Some("/tmp/clip")).unwrap();
        for label in [
            "sbx.clipboard-read=image/*",
            "sbx.clipboard-write=*/*",
            "sbx.clipboard-dir=/tmp/clip",
        ] {
            assert!(line.contains(label), "{label}: {line}");
        }
        let e = recreate(None).unwrap_err();
        assert!(
            format!("{e:#}").contains("clipboard@1: this host has no clipboard"),
            "{e:#}"
        );
    }

    /// A kit's display request is recorded on the sandbox, whose workload and commands are told
    /// the session; without one a sandbox gets neither.
    /// tck: display@1/session-type, display@1/no-grant, display@1/display-access
    #[test]
    fn a_kits_display_is_recorded_and_named_in_the_environment() {
        let kit = r#"{"schemaVersion":"3","kind":"mixin","name":"shown","capabilities":[
            {"type":"com.docker.sandbox/display@1"}]}"#;
        let created = |kits: &[&str]| {
            let mut t = kit_env();
            v3_kit(&t, "shown", kit, &[]);
            let args = ["create", "--name", "claude-proj", "claude", "."];
            let label = created_label(&t, &[&args[..], kits].concat());
            existing(&t, &[("sbx.create", &label)]);
            t.sbt(&["recreate", "claude-proj", "-f"]).unwrap();
            t.create_line()
        };
        let line = created(&["--kit", "./shown"]);
        for part in [
            "sbx.display=true",
            "-e XDG_SESSION_TYPE=wayland",
            "-e XDG_RUNTIME_DIR=/run/smolbento/display",
            "-e WAYLAND_DISPLAY=wayland-0",
        ] {
            assert!(line.contains(part), "{part}: {line}");
        }
        let line = created(&[]);
        assert!(!line.contains("sbx.display"), "{line}");
        assert!(!line.contains("XDG_SESSION_TYPE"), "{line}");
    }

    /// A tmpfs volume has no kept record, so its sandbox's own is compared.
    /// tck: volume@1/recreate-config-compatible
    #[test]
    fn a_tmpfs_volume_that_changed_is_refused_before_the_delete() {
        let mut t = kit_env();
        let kit = r#"{"schemaVersion":"3","kind":"mixin","name":"vol","capabilities":[
            {"type":"com.docker.sandbox/volume@1","config":{"path":"/data"}}]}"#;
        v3_kit(&t, "vol", kit, &[]);
        let args = [
            "create",
            "--name",
            "claude-proj",
            "claude",
            ".",
            "--kit",
            "./vol",
        ];
        let label = created_label(&t, &args);
        existing(
            &t,
            &[
                ("sbx.create", &label),
                ("sbx.volumes", r#"[{"path":"/data"}]"#),
            ],
        );
        let e = t.sbt(&["recreate", "claude-proj", "-f"]).unwrap_err();
        assert!(format!("{e:#}").contains("tmpfs volume /data"), "{e:#}");
        assert!(!t.made("machine delete"), "{:#?}", t.calls());
    }

    #[test]
    fn a_failed_create_says_how_to_retry() {
        let mut t = kit_env();
        let label = created_label(
            &t,
            &["create", "--name", "claude-proj", "claude", "-e", "A=b c"],
        );
        existing(&t, &[("sbx.create", &label)]);
        t.runner()
            .fail(&["machine", "create"], "STORAGE_ERROR", "disk full");
        t.runner()
            .fail(&["machine", "status"], "NOT_FOUND", "vm not found");
        let e = format!(
            "{:#}",
            t.sbt(&["recreate", "claude-proj", "-f"]).unwrap_err()
        );
        let retry = format!(
            "cd {} && bento create --name claude-proj claude -e 'A=b c'",
            t.ctx.cwd.display()
        );
        assert!(e.contains(&retry) && e.contains("disk full"), "{e}");
    }

    #[test]
    fn deletes_nothing_it_cannot_create_again() {
        let mut t = kit_env();
        let good = created_label(&t, &["create", "claude", "."]);
        let bad_kit = created_label(&t, &["create", "claude", ".", "--kit", "./missing"]);
        let gone = r#"{"cwd":"/no/such/dir","args":["create","claude","."]}"#;
        for (labels, want) in [
            (vec![], "doesn't record how it was created"),
            (vec![("sbx.create", &*good), ("sbx.clone", "/r")], "--clone"),
            (
                vec![("sbx.create", &*good), ("sbx.fork-of", "p")],
                "is a fork",
            ),
            (vec![("sbx.create", &*bad_kit)], "missing"),
            (vec![("sbx.create", gone)], "/no/such/dir"),
        ] {
            existing(&t, &labels);
            let e = format!(
                "{:#}",
                t.sbt(&["recreate", "claude-proj", "-f"]).unwrap_err()
            );
            assert!(e.contains(want), "{want}: {e}");
        }
        existing(&t, &[("sbx.create", &good)]);
        let e = t.sbt_err(&["recreate", "claude-proj"]);
        assert!(e.contains("Everything inside it is lost"), "{e}");
        assert!(!t.made("machine delete"), "{:#?}", t.calls());
    }
}

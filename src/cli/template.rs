//! `bento template`: saved sandbox templates (spec Phase 5d).

use std::io::Write;

use anyhow::{Context, Result, bail};
use serde::Serialize;

use super::args::{
    TemplateCmd, TemplateLoadArgs, TemplateLsArgs, TemplatePruneArgs, TemplateRmArgs,
    TemplateSaveArgs,
};
use super::lifecycle::stop_sandbox;
use super::ls::age;
use super::progress::Progress;
use super::{Ctx, Done, Unsupported, confirm, confirm_or, table};
use crate::sandbox;
use crate::smolvm::Runner;
use crate::templates::{Entry, Store, TemplateRef};

pub fn run<R: Runner>(ctx: &mut Ctx<R>, cmd: TemplateCmd) -> Result<i32> {
    match cmd {
        TemplateCmd::Inspect(_) => bail!(Unsupported(
            "'template inspect' requires --cloud in v1; local templates are smolvm packs; \
             list them with bento template ls"
                .into(),
        )),
        TemplateCmd::Save(a) => save(ctx, &a).map(|()| 0),
        TemplateCmd::Ls(a) => ls(ctx, &a).map(|()| 0),
        TemplateCmd::Rm(a) => rm(ctx, &a).map(|()| 0),
        TemplateCmd::Load(a) => load(ctx, &a).map(|()| 0),
        TemplateCmd::Prune(a) => prune(ctx, &a).map(|()| 0),
    }
}

#[derive(Serialize)]
struct Row<'a> {
    /// sbx 0.55: the full digest, as `digest` too.
    id: String,
    repository: &'a str,
    tag: &'a str,
    digest: String,
    flavor: &'a str,
    created_at: &'a str,
    size: u64,
}

fn ls<R: Runner>(ctx: &Ctx<R>, a: &TemplateLsArgs) -> Result<()> {
    // `--all` adds untagged images in sbx; every template here has a tag.
    let all = Store::new(&ctx.paths).list()?;
    let rows: Vec<Row> = all
        .iter()
        .map(|e| Row {
            id: e.digest_ref(),
            repository: &e.repository,
            tag: &e.tag,
            digest: e.digest_ref(),
            flavor: &e.agent,
            created_at: &e.created_at,
            size: e.size,
        })
        .collect();
    let mut out = &ctx.out;
    if a.quiet {
        all.iter().try_for_each(|e| writeln!(out, "{}", e.full()))?;
    } else if let Some(text) = a.output.structured(&rows)? {
        write!(out, "{text}")?;
    } else {
        let mut head = vec!["REPOSITORY", "TAG", "IMAGE ID", "FLAVOR", "CREATED"];
        if a.digests {
            head.insert(2, "DIGEST");
        }
        let mut lines = Vec::new();
        for e in &all {
            let created = created(e).map_or_else(String::new, |t| age(ctx.now - t));
            let id = if a.no_trunc {
                e.digest_ref()
            } else {
                e.id.clone()
            };
            let mut line = vec![
                e.repository.clone(),
                e.tag.clone(),
                id,
                e.agent.clone(),
                created,
            ];
            if a.digests {
                line.insert(2, e.digest_ref());
            }
            lines.push(line);
        }
        write!(out, "{}", table(&head, lines))?;
    }
    Ok(())
}

fn rm<R: Runner>(ctx: &Ctx<R>, a: &TemplateRmArgs) -> Result<()> {
    let store = Store::new(&ctx.paths);
    let found = store.find(&a.name).map_err(|e| {
        if e.downcast_ref::<crate::templates::Ambiguous>().is_some() {
            anyhow::anyhow!(
                "cannot remove template \"{n}\": \"{n}\" matches more than one template\n  try: bento template ls",
                n = a.name
            )
        } else {
            e
        }
    })?;
    let Some(e) = found else {
        bail!(
            "cannot remove template \"{n}\": no template \"{n}\"\n  try: bento template ls",
            n = a.name
        );
    };
    let q = format!("Remove template \"{}\"? This cannot be undone.", a.name);
    confirm_or(
        ctx,
        &q,
        a.force,
        "stdin is not a terminal; pass --force to skip the confirmation\n  try: bento template rm --force",
    )?;
    store.remove(&e)?;
    let mut out = &ctx.out;
    let doc = [Done {
        action: "removed".into(),
        resource: "template",
        name: a.name.clone(),
    }];
    match a.output.structured(&doc)? {
        Some(text) => write!(out, "{text}")?,
        None => writeln!(out, "Removed template {}", a.name)?,
    }
    Ok(())
}

/// When `e` was saved, in Unix seconds.
fn created(e: &Entry) -> Option<i64> {
    let t = humantime::parse_rfc3339(&e.created_at).ok()?;
    Some(t.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs() as i64)
}

/// `template prune`: with `--all`, the templates no sandbox was made from (sbx's default takes
/// untagged images, and every template has a tag).
fn prune<R: Runner>(ctx: &Ctx<R>, a: &TemplatePruneArgs) -> Result<()> {
    let cutoff = super::lifecycle::cutoff(&a.filter, ctx.now)?;
    let store = Store::new(&ctx.paths);
    // Failing to list sandboxes fails the prune: a template in use must never go.
    let used: Vec<String> = (sandbox::list(&ctx.vm)?.into_iter())
        .filter_map(|s| s.meta.rec.template)
        .collect();
    let gone: Vec<_> = (store.list()?.into_iter())
        .filter(|e| a.all && !used.contains(&e.full()))
        .filter(|e| cutoff.is_none_or(|c| created(e).is_some_and(|t| t < c)))
        .collect();
    let mut out = &ctx.out;
    if a.dry_run {
        #[derive(serde::Serialize)]
        struct Candidate {
            created_at: String,
            id: String,
            name: String,
        }
        let candidates: Vec<Candidate> = (gone.iter())
            .map(|e| Candidate {
                created_at: e.created_at.clone(),
                id: e.digest_ref(),
                name: e.full(),
            })
            .collect();
        match a
            .output
            .structured(&serde_json::json!({ "candidates": candidates }))?
        {
            Some(text) => write!(out, "{text}")?,
            None => {
                let lines = (gone.iter())
                    .map(|e| {
                        let ago = created(e).map_or_else(String::new, |t| age(ctx.now - t));
                        vec![e.full(), e.id.clone(), ago]
                    })
                    .collect();
                write!(out, "{}", table(&["IMAGE", "IMAGE ID", "CREATED"], lines))?;
            }
        }
        return Ok(());
    }
    if gone.is_empty() {
        return Ok(());
    }
    let q = format!(
        "Remove {} unused templates? This cannot be undone.",
        gone.len()
    );
    confirm_or(
        ctx,
        &q,
        a.force,
        "stdin is not a terminal; pass --force to skip the confirmation\n  try: bento template prune --force",
    )?;
    let mut done = Vec::new();
    for e in &gone {
        store.remove(e)?;
        done.push(Done {
            action: "removed".into(),
            resource: "template",
            name: e.full(),
        });
    }
    match a.output.structured(&done)? {
        Some(text) => write!(out, "{text}")?,
        None => {
            for d in &done {
                writeln!(out, "Removed template {}", d.name)?;
            }
        }
    }
    Ok(())
}

/// `--capture-mode` and `--description` take effect only with sbx's `--cloud`: accepted, as sbx
/// accepts them locally, with the capture mode checked.
fn cloud_only(capture_mode: Option<&str>) -> Result<()> {
    match capture_mode {
        None | Some("disk" | "all") => Ok(()),
        Some(m) => bail!("--capture-mode must be disk or all, not {m:?}"),
    }
}

fn load<R: Runner>(ctx: &Ctx<R>, a: &TemplateLoadArgs) -> Result<()> {
    cloud_only(a.capture_mode.as_deref())?;
    if a.name.is_some() {
        bail!(
            "'template load' (local) takes one argument (FILE)\n  try: bento template load --help"
        );
    }
    let f = a.file.display();
    let p = Progress::for_ctx(ctx, false);
    let step = p.step(&format!("image from {f}"), "loading");
    step.finish(Store::new(&ctx.paths).import(&a.file), "loaded")?;
    writeln!(&ctx.out, "Loaded image from {f}")?;
    Ok(())
}

fn save<R: Runner>(ctx: &Ctx<R>, a: &TemplateSaveArgs) -> Result<()> {
    cloud_only(a.capture_mode.as_deref())?;
    let r = TemplateRef::parse(&a.tag)?;
    let sb = sandbox::get(&ctx.vm, &a.sandbox)?;
    sb.check_finished()?;
    if let Some(t) = &sb.meta.rec.template {
        bail!(
            "cannot save {}: it was created from template {t}, and smolvm can't save a sandbox \
             made from a template yet",
            sb.name()
        );
    }
    if sb.meta.mcp.is_some() {
        bail!(
            "cannot save {}: it was created with --static-mcp, and a sandbox made from the \
             template would list those MCP servers without their secrets or network access",
            sb.name()
        );
    }
    if sb.is_running() {
        let refused = || {
            anyhow::anyhow!(
                "cannot save a running sandbox; stop it first with:\n  try: bento stop {}",
                sb.name()
            )
        };
        if !ctx.can_prompt() {
            return Err(refused());
        }
        let q = format!(
            "Sandbox {} is running and must be stopped before saving. Stop it now?",
            sb.name()
        );
        confirm(ctx, &q, false).map_err(|_| refused())?;
        stop_sandbox(ctx, &sb)?;
    }
    // Held to the end: a start would change the disk while it's read.
    let Some(_lock) = crate::provision::lock_stopped(ctx, sb.name())? else {
        bail!(
            "another command is starting or removing {0}; stop it first with:\n  try: bento stop {0}",
            sb.name()
        );
    };
    let store = Store::new(&ctx.paths);
    let p = Progress::for_ctx(ctx, false);
    let step = p.step(&format!("image in sandbox {}", sb.name()), "snapshotting");
    // The temp dir is removed on drop, so a failed pack leaves nothing behind.
    let tmp = store.temp_dir()?;
    let out = tmp.path().join("pack");
    let packed = ctx.vm.pack_from_vm(&sb.machine, &out);
    step.finish(packed, "snapshotted")
        .with_context(|| format!("saving {}", sb.name()))?;
    let entry = store.add(
        Entry {
            repository: r.repository,
            tag: r.tag,
            agent: sb.meta.agent.clone(),
            image: sb.image.clone().unwrap_or_default(),
            kits: sb.meta.rec.kits.clone(),
            command: sb.meta.rec.command.clone().unwrap_or_default(),
            created_at: crate::util::rfc3339(ctx.now),
            ..Default::default()
        },
        &tmp.path().join("pack.smolmachine"),
    )?;
    if let Some(file) = &a.output {
        let f = file.display();
        let step = p.step(&format!("image to {f}"), "exporting");
        step.finish(store.export(&entry, file), "exported")?;
        writeln!(&ctx.out, "Exported image to {f}")?;
    }
    writeln!(&ctx.out, "Saved template {}", entry.full())?;
    if !sb.meta.rec.env_names.is_empty() {
        eprintln!(
            "note: the template holds the values of {}, which anyone you give it to can read; for a \
             secret, use `bento secret set` instead of -e",
            sb.meta.rec.env_names.join(", ")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::templates::Store;
    use crate::testutil::*;

    /// A sandbox `a` (machine `sbx-a`) and a pack step that writes the stub and `pack.smolmachine`.
    fn env_with_sandbox(state: &str, extra: &[(&str, &str)]) -> TestEnv {
        let t = test_env(&[]);
        let mut labels = vec![
            ("sbx.name", "a"),
            ("sbx.agent", "shell"),
            ("sbx.docker", "true"),
            ("sbx.command", r#"["shell"]"#),
            (
                "sbx.kits",
                r#"[{"name":"shell","ref":"docker.io/sbx/shell:latest@sha256:ab"}]"#,
            ),
        ];
        labels.extend_from_slice(extra);
        let r = t.runner();
        r.ok(
            &["machine", "status", "-n", "sbx-a"],
            &machine_json("sbx-a", state, &labels),
        );
        r.ok(&["machine", "stop"], "");
        r.ok(&["pack", "create"], "");
        r.during(&["pack", "create"], |args| {
            let out = args.last().unwrap();
            std::fs::write(out, "stub").unwrap();
            std::fs::write(format!("{out}.smolmachine"), "packed").unwrap();
        });
        t
    }

    #[test]
    fn save_packs_a_stopped_sandbox() {
        let mut t = env_with_sandbox("stopped", &[]);
        t.sbt(&["template", "save", "a", "chk-tpl:v1"]).unwrap();
        let out = t.stdout();
        assert!(
            out.ends_with("Saved template docker.io/library/chk-tpl:v1\n"),
            "{out}"
        );
        let line = t.calls_of("pack").remove(0);
        assert!(
            line.starts_with("pack create --from-vm sbx-a --no-sign -o "),
            "{line}"
        );
        let store = Store::new(&t.ctx.paths);
        let e = store.find("chk-tpl:v1").unwrap().unwrap();
        assert_eq!((e.agent.as_str(), e.image.as_str()), ("shell", "img"));
        assert_eq!(std::fs::read_to_string(store.pack(&e)).unwrap(), "packed");
        // Only the index and the pack are left: the stub and temp dir are gone.
        assert_eq!(std::fs::read_dir(&store.dir).unwrap().count(), 2);
    }

    #[test]
    fn a_sandbox_being_started_is_not_saved() {
        let mut t = env_with_sandbox("stopped", &[]);
        let _start = crate::config::lock(&t.ctx.paths.cache.join("starts").join("a")).unwrap();
        let err = t.sbt_err(&["template", "save", "a", "t:1"]);
        assert!(err.starts_with("another command is starting"), "{err}");
        assert!(!t.made("pack"));
    }

    #[test]
    fn save_refuses_a_sandbox_created_with_static_mcp() {
        for label in ["linear,files", ""] {
            let mut t = env_with_sandbox("stopped", &[("sbx.mcp", label)]);
            let err = t.sbt_err(&["template", "save", "a", "t:1"]);
            assert!(err.contains("--static-mcp"), "{err}");
            assert!(!t.made("pack create"), "{:#?}", t.calls());
        }
    }

    #[test]
    fn a_bare_name_is_latest() {
        let mut t = env_with_sandbox("stopped", &[]);
        t.sbt(&["template", "save", "a", "chk-tpl"]).unwrap();
        assert!(
            t.stdout()
                .ends_with("Saved template docker.io/library/chk-tpl:latest\n")
        );
    }

    #[test]
    fn a_running_sandbox_without_a_terminal_is_refused() {
        let mut t = env_with_sandbox("running", &[]);
        let err = t.sbt_err(&["template", "save", "a", "t"]);
        assert_eq!(
            err,
            "cannot save a running sandbox; stop it first with:\n  try: bento stop a"
        );
        assert!(!t.made("pack"));
    }

    #[test]
    fn a_template_sandbox_is_refused() {
        let mut t = env_with_sandbox("stopped", &[("sbx.template", "docker.io/library/t:v1")]);
        let err = t.sbt_err(&["template", "save", "a", "t2"]);
        assert_eq!(
            err,
            "cannot save a: it was created from template docker.io/library/t:v1, and smolvm \
             can't save a sandbox made from a template yet"
        );
    }

    #[test]
    fn rm_refuses_an_ambiguous_id_prefix() {
        let mut t = test_env(&[]);
        let a = with_template(&t, "t:a");
        with_template(&t, "t:b");
        // Give the second entry an id sharing the first's 8-char prefix, by editing the index.
        let idx = Store::new(&t.ctx.paths).dir.join(crate::templates::INDEX);
        let mut v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&idx).unwrap()).unwrap();
        v["templates"][1]["id"] = format!("{}ffff", &a.id[..8]).into();
        std::fs::write(&idx, v.to_string()).unwrap();
        let err = t
            .sbt(&["template", "rm", "-f", &a.id[..6]])
            .unwrap_err()
            .to_string();
        let n = &a.id[..6];
        assert_eq!(
            err,
            format!(
                "cannot remove template \"{n}\": \"{n}\" matches more than one template\n  try: bento template ls"
            )
        );
        assert_eq!(Store::new(&t.ctx.paths).list().unwrap().len(), 2);
    }

    #[test]
    fn output_exports_an_archive() {
        let mut t = env_with_sandbox("stopped", &[]);
        let file = t.ctx.cwd.join("t.tar");
        let f = file.to_str().unwrap();
        t.sbt(&["template", "save", "a", "t:v1", "--output", f])
            .unwrap();
        let out = t.stdout();
        let want = format!("Exported image to {f}\nSaved template docker.io/library/t:v1\n");
        assert!(out.ends_with(&want), "{out}");
        assert!(file.exists());
    }

    #[test]
    fn a_failed_pack_leaves_no_template() {
        let mut t = env_with_sandbox("stopped", &[]);
        t.runner().fail(&["pack", "create"], "AGENT", "timed out");
        assert!(t.sbt(&["template", "save", "a", "t"]).is_err());
        let store = Store::new(&t.ctx.paths);
        assert!(store.list().unwrap().is_empty());
        let left: Vec<_> = std::fs::read_dir(&store.dir).unwrap().collect();
        assert!(left.is_empty(), "temp dir removed: {left:?}");
    }

    fn with_template(t: &TestEnv, name: &str) -> crate::templates::Entry {
        let store = Store::new(&t.ctx.paths);
        let src = t
            .ctx
            .cwd
            .join(format!("{}.smolmachine", name.replace(':', "_")));
        std::fs::write(&src, name).unwrap();
        let r = crate::templates::TemplateRef::parse(name).unwrap();
        store
            .add(
                crate::templates::Entry {
                    repository: r.repository,
                    tag: r.tag,
                    agent: "shell".into(),
                    image: "img".into(),
                    created_at: "1970-01-12T13:46:30Z".into(),
                    kits: crate::testutil::saved_template_kits(t, "shell"),
                    command: vec!["bash".into(), "-l".into()],
                    ..Default::default()
                },
                &src,
            )
            .unwrap()
    }

    #[test]
    fn ls_table_json_and_quiet() {
        let mut t = test_env(&[]);
        let e = with_template(&t, "chk-tpl:v1");
        t.sbt(&["template", "ls"]).unwrap();
        let out = t.stdout();
        let mut lines = out.lines();
        let header = lines.next().unwrap();
        assert!(
            header.starts_with("REPOSITORY") && header.contains("IMAGE ID"),
            "{out}"
        );
        let row = lines.next().unwrap();
        assert!(row.starts_with("docker.io/library/chk-tpl"), "{row}");
        assert!(
            row.contains(&e.id) && row.contains("shell") && row.contains("10s"),
            "{row}"
        );
        t.sbt(&["template", "ls", "--json"]).unwrap();
        let v: serde_json::Value = serde_json::from_str(&t.stdout()).unwrap();
        // sbx 0.55: the full digest as both `id` and `digest`.
        let digest = format!("sha256:{}", e.digest);
        assert_eq!(e.digest.len(), 64);
        assert!(e.digest.starts_with(&e.id));
        assert_eq!(
            v,
            serde_json::json!([{"id": digest, "repository": "docker.io/library/chk-tpl",
                "tag": "v1", "digest": digest, "flavor": "shell",
                "created_at": "1970-01-12T13:46:30Z", "size": e.size}])
        );
        t.sbt(&["template", "ls", "-q"]).unwrap();
        assert_eq!(t.stdout(), "docker.io/library/chk-tpl:v1\n");
    }

    #[test]
    fn ls_digests_no_trunc_and_all() {
        let mut t = test_env(&[]);
        let e = with_template(&t, "chk-tpl:v1");
        let digest = format!("sha256:{}", e.digest);
        t.sbt(&["template", "ls", "--digests"]).unwrap();
        let out = t.stdout();
        assert!(
            out.lines().next().unwrap().contains("TAG  ") && out.contains("DIGEST"),
            "{out}"
        );
        assert!(out.contains(&digest), "{out}");
        t.sbt(&["template", "ls", "--no-trunc", "-a"]).unwrap();
        let out = t.stdout();
        assert!(!out.contains("DIGEST") && out.contains(&digest), "{out}");
    }

    #[test]
    fn rm_needs_force_without_a_terminal() {
        let mut t = test_env(&[]);
        with_template(&t, "t:v1");
        let err = t.sbt_err(&["template", "rm", "t:v1"]);
        assert_eq!(
            err,
            "stdin is not a terminal; pass --force to skip the confirmation\n  try: bento template rm --force"
        );
        t.sbt(&["template", "rm", "-f", "t:v1"]).unwrap();
        assert_eq!(t.stdout(), "Removed template t:v1\n");
        assert!(Store::new(&t.ctx.paths).list().unwrap().is_empty());
    }

    #[test]
    fn rm_by_id_prefix_and_json() {
        let mut t = test_env(&[]);
        let e = with_template(&t, "t:v2");
        t.sbt(&["template", "rm", "-f", "--json", &e.id[..6]])
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&t.stdout()).unwrap();
        assert_eq!(
            v,
            serde_json::json!([{"action": "removed", "resource": "template", "name": &e.id[..6]}])
        );
    }

    #[test]
    fn rm_missing() {
        let mut t = test_env(&[]);
        let err = t.sbt_err(&["template", "rm", "-f", "t:nope"]);
        assert_eq!(
            err,
            "cannot remove template \"t:nope\": no template \"t:nope\"\n  try: bento template ls"
        );
    }

    #[test]
    fn load_round_trips_an_export() {
        let mut t = test_env(&[]);
        let e = with_template(&t, "t:v1");
        let store = Store::new(&t.ctx.paths);
        let file = t.ctx.cwd.join("t.tar");
        store.export(&e, &file).unwrap();
        store.remove(&e).unwrap();
        let f = file.to_str().unwrap();
        // Cloud-only in sbx, so accepted locally and of no effect, as there.
        let cloud = [
            "--capture-mode",
            "all",
            "--description",
            "nightly",
            "--cpus",
            "2",
            "--memory-mib",
            "4096",
        ];
        t.sbt(&[&["template", "load", f][..], &cloud].concat())
            .unwrap();
        assert!(t.stdout().ends_with(&format!("Loaded image from {f}\n")));
        assert_eq!(store.list().unwrap(), vec![e]);
    }

    #[test]
    fn capture_mode_is_disk_or_all() {
        let mut t = test_env(&[]);
        let err = t.sbt_err(&["template", "load", "x.tar", "--capture-mode", "ram"]);
        assert_eq!(err, "--capture-mode must be disk or all, not \"ram\"");
    }

    /// Templates are always tagged, so only `--all` prunes: the ones no sandbox was made from.
    #[test]
    fn prune_all_removes_the_templates_no_sandbox_uses() {
        let mut t = test_env(&[]);
        let used = with_template(&t, "t:v1");
        with_template(&t, "u:v1");
        t.sandboxes(&[("a1", "stopped", &[("sbx.template", &used.full())])]);
        let store = Store::new(&t.ctx.paths);
        t.sbt(&["template", "prune", "-f"]).unwrap();
        assert_eq!(store.list().unwrap().len(), 2, "untagged only: none here");
        t.stdout();
        t.sbt(&["template", "prune", "--all", "--dry-run"]).unwrap();
        let out = t.stdout();
        assert!(out.starts_with("IMAGE"), "{out}");
        assert!(
            out.contains("docker.io/library/u:v1") && !out.contains("t:v1"),
            "{out}"
        );
        assert_eq!(store.list().unwrap().len(), 2, "a dry run removes nothing");
        // Created in 1970: an until= after that still matches, one before doesn't.
        t.sbt(&[
            "template",
            "prune",
            "--all",
            "-f",
            "--filter",
            "until=1970-01-01T00:00:00Z",
        ])
        .unwrap();
        assert_eq!(store.list().unwrap().len(), 2);
        t.sbt(&["template", "prune", "--all", "-f"]).unwrap();
        assert_eq!(store.list().unwrap(), vec![used]);
        assert!(
            t.stdout()
                .contains("Removed template docker.io/library/u:v1")
        );
    }

    #[test]
    fn load_refuses_a_name() {
        let mut t = test_env(&[]);
        let err = t.sbt_err(&["template", "load", "x.tar", "name"]);
        assert_eq!(
            err,
            "'template load' (local) takes one argument (FILE)\n  try: bento template load --help"
        );
    }
}

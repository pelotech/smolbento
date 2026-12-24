//! ls: sbx's columns (SANDBOX AGENT STATUS PORTS WORKSPACE CREATED) or JSON/YAML.

use std::io::Write;

use anyhow::Result;
use serde::Serialize;

use super::{Ctx, Format, LsArgs, table};
use crate::sandbox::{self, Sandbox, name};
use crate::smolvm::{MachineState, PublishedPort, Runner};

pub fn run<R: Runner>(ctx: &mut Ctx<R>, a: &LsArgs) -> Result<i32> {
    let mut sandboxes = sandbox::list(&ctx.vm)?;
    // sbx's ls has no --all.
    sandboxes.retain(|s| !name::is_internal(s.name()));
    // Ports are in a running sandbox's status only; `-q` prints names alone.
    for sb in sandboxes.iter_mut().filter(|s| s.is_running() && !a.quiet) {
        if let Some(full) = ctx.vm.status(&sb.machine)? {
            sb.ports = full.published_ports;
        }
    }
    let format = a.output.pick();
    write!(
        &ctx.out,
        "{}",
        render(&sandboxes, format, a.quiet, ctx.now)?
    )?;
    Ok(0)
}

#[derive(Serialize)]
struct Row<'a> {
    name: &'a str,
    agent: &'a str,
    status: &'static str,
    ports: &'a [PublishedPort],
    /// The `sbx.workspaces` labels: `path[:target][:ro]`, as sbx 0.55 lists them.
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    workspaces: &'a [String],
    /// `host:guest[:ro]`, every mount (`Meta::mounts`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    mounts: Vec<String>,
    created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    fork_of: Option<&'a str>,
}

pub(super) fn status(state: MachineState) -> &'static str {
    match state {
        MachineState::Running => "running",
        MachineState::Stopped => "stopped",
        MachineState::Created => "created",
        MachineState::Other => "unknown",
    }
}

pub fn render(sandboxes: &[Sandbox], format: Format, quiet: bool, now: i64) -> Result<String> {
    if quiet {
        return Ok(sandboxes
            .iter()
            .map(|s| format!("{}\n", s.name()))
            .collect());
    }
    let rows: Vec<Row> = sandboxes
        .iter()
        .map(|s| Row {
            name: s.name(),
            agent: &s.meta.agent,
            status: status(s.state),
            ports: &s.ports,
            workspaces: &s.meta.workspaces,
            mounts: s.meta.mount_args(),
            created_at: crate::util::rfc3339(s.meta.created),
            fork_of: s.meta.fork_of.as_deref(),
        })
        .collect();
    if let Some(text) = format.structured(&rows)? {
        return Ok(text);
    }
    if rows.is_empty() {
        return Ok("No sandboxes found\n".into());
    }
    let head = [
        "SANDBOX",
        "AGENT",
        "STATUS",
        "PORTS",
        "WORKSPACE",
        "CREATED",
    ];
    let mut lines = Vec::new();
    for (row, sb) in rows.iter().zip(sandboxes) {
        let dot = if sb.is_running() { "●" } else { "○" };
        let ports = row
            .ports
            .iter()
            .map(|p| format!("127.0.0.1:{}->{}", p.host, p.guest))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(vec![
            row.name.into(),
            row.agent.into(),
            format!("{dot} {}", row.status),
            ports,
            if row.workspaces.is_empty() {
                "-".into()
            } else {
                row.workspaces.join(", ")
            },
            age(now - sb.meta.created),
        ]);
    }
    Ok(table(&head, lines))
}

/// sbx-style relative age: `5s`, `2m`, `3h`, `4d`.
pub fn age(secs: i64) -> String {
    let s = secs.max(0);
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{}m", s / 60),
        3600..86400 => format!("{}h", s / 3600),
        _ => format!("{}d", s / 86400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::Meta;
    use crate::smolvm::{MachineState, PublishedPort};

    fn sb(
        name: &str,
        state: MachineState,
        created: i64,
        ports: Vec<PublishedPort>,
        workspace: Option<&str>,
    ) -> Sandbox {
        Sandbox {
            meta: Meta {
                name: name.into(),
                agent: "claude".into(),
                workspaces: workspace.map(|w| vec![w.to_string()]).unwrap_or_default(),
                created,
                ..Default::default()
            },
            machine: format!("sbx-{name}"),
            state,
            ports,
            image: None,
            open: false,
        }
    }

    fn sample() -> Vec<Sandbox> {
        vec![
            sb(
                "claude-myrepo",
                MachineState::Running,
                999_998,
                vec![PublishedPort {
                    host: 18080,
                    guest: 80,
                }],
                Some("/Users/dev/myrepo"),
            ),
            sb(
                "shell-scratch",
                MachineState::Stopped,
                900_000,
                vec![],
                None,
            ),
        ]
    }

    #[test]
    fn table() {
        insta::assert_snapshot!(render(&sample(), Format::Table, false, 1_000_000).unwrap());
    }

    #[test]
    fn json() {
        insta::assert_snapshot!(render(&sample(), Format::Json, false, 1_000_000).unwrap());
    }

    #[test]
    fn json_fork_of_only_on_forks() {
        let mut v = sample();
        v[0].meta.fork_of = Some("a".into());
        let rows: serde_json::Value =
            serde_json::from_str(&render(&v, Format::Json, false, 1_000_000).unwrap()).unwrap();
        assert_eq!(rows[0]["fork_of"], "a");
        assert!(rows[1].get("fork_of").is_none());
    }

    #[test]
    fn yaml_fork_of_only_on_forks() {
        let mut v = sample();
        v[0].meta.fork_of = Some("a".into());
        let out = render(&v, Format::Yaml, false, 1_000_000).unwrap();
        assert_eq!(out.matches("fork_of").count(), 1, "{out}");
        assert!(out.contains("fork_of: a"), "{out}");
    }

    #[test]
    fn yaml() {
        insta::assert_snapshot!(render(&sample(), Format::Yaml, false, 1_000_000).unwrap());
    }

    #[test]
    fn ls_lists_every_workspace_and_mount() {
        let mut s = sb("claude-p", MachineState::Stopped, 999_000, vec![], None);
        s.meta.workspaces = vec!["/w/p".into(), "/w/d:/opt/d:ro".into()];
        let table = render(std::slice::from_ref(&s), Format::Table, false, 1_000_000).unwrap();
        assert!(table.contains("/w/p, /w/d:/opt/d:ro"), "{table}");
        let json = render(&[s], Format::Json, false, 1_000_000).unwrap();
        let row: serde_json::Value = serde_json::from_str(&json).unwrap();
        let row = &row[0];
        assert_eq!(
            row["workspaces"],
            serde_json::json!(["/w/p", "/w/d:/opt/d:ro"])
        );
        assert_eq!(
            row["mounts"],
            serde_json::json!(["/w/p:/w/p", "/w/d:/opt/d:ro"])
        );
        assert!(row.get("workspace").is_none(), "{row}");
        // sbx 0.55 leaves both out for a sandbox without mounts.
        let bare = sb("shell-x", MachineState::Stopped, 999_000, vec![], None);
        let json = render(&[bare], Format::Json, false, 1_000_000).unwrap();
        let row: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(
            row[0].get("workspaces").is_none() && row[0].get("mounts").is_none(),
            "{row}"
        );
    }

    #[test]
    fn quiet_and_empty() {
        assert_eq!(
            render(&sample(), Format::Table, true, 0).unwrap(),
            "claude-myrepo\nshell-scratch\n"
        );
        assert_eq!(
            render(&[], Format::Table, false, 0).unwrap(),
            "No sandboxes found\n"
        );
        assert_eq!(render(&[], Format::Json, false, 0).unwrap(), "[]\n");
    }

    #[test]
    fn internal_sandboxes_are_hidden() {
        use crate::testutil::{machine_json, test_env};
        let mut t = test_env(&[]);
        let ls = format!(
            "[{},{}]",
            machine_json("sbx-_builder", "stopped", &[("sbx.name", "_builder")]),
            machine_json("sbx-a1", "stopped", &[("sbx.name", "a1")]),
        );
        t.runner().ok(&["machine", "ls", "--json"], &ls);
        for args in [&["ls"][..], &["ls", "-q"], &["ls", "--json"]] {
            t.sbt(args).unwrap();
            let out = t.stdout();
            assert!(out.contains("a1"), "{out}");
            assert!(!out.contains("_builder"), "{args:?}: {out}");
        }
    }

    #[test]
    fn ages() {
        assert_eq!(age(5), "5s");
        assert_eq!(age(125), "2m");
        assert_eq!(age(7200), "2h");
        assert_eq!(age(3 * 86400), "3d");
    }

    /// A running sandbox's ports come from its status; a stopped one has none to ask for.
    #[test]
    fn ls_shows_a_running_sandboxs_ports() {
        let mut t = crate::testutil::test_env(&[]);
        t.sandboxes(&[("a", "running", &[]), ("b", "stopped", &[])]);
        let mut status: serde_json::Value =
            serde_json::from_str(&crate::testutil::sandbox_json("a", "running", &[])).unwrap();
        status["published_ports"] = serde_json::json!([{"host": 18080, "guest": 80}]);
        t.runner()
            .ok(&["machine", "status", "-n", "sbx-a"], &status.to_string());
        t.sbt(&["ls"]).unwrap();
        assert!(t.stdout().contains("18080"), "{}", t.stdout());
        let statuses: Vec<String> = t
            .calls()
            .into_iter()
            .filter(|l| l.contains("status"))
            .collect();
        assert_eq!(statuses, ["machine status -n sbx-a --json"]);
    }

    /// `ls -q` prints names alone: no ports to ask for.
    #[test]
    fn quiet_ls_asks_for_no_ports() {
        let mut t = crate::testutil::test_env(&[]);
        t.sandboxes(&[("a", "running", &[])]);
        t.sbt(&["ls", "-q"]).unwrap();
        assert_eq!(t.calls(), ["machine ls --json"]);
    }
}

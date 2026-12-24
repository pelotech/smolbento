//! `bento df`: disk usage, in sbx's rows. Images are saved templates (the ones a sandbox was made
//! from are active), containers are sandboxes (running ones are active; a stopped one's disks are
//! reclaimable by removing it), and the kit cache is the kits bento pulled.

use anyhow::Result;
use std::io::Write;

use super::args::DfArgs;
use super::{Ctx, table};
use crate::sandbox::{self, Sandbox, name};
use crate::smolvm::Runner;
use crate::templates::Store;
use crate::util::{disk_usage, human_bytes};

/// One row: sbx's `summaries` entry. `None` counts show as `-`.
#[derive(serde::Serialize)]
struct Summary {
    #[serde(rename = "type")]
    kind: &'static str,
    total_count: Option<usize>,
    active: Option<usize>,
    size: u64,
    reclaimable: u64,
}

pub fn run<R: Runner>(ctx: &Ctx<R>, a: &DfArgs) -> Result<i32> {
    let sandboxes = sandbox::list(&ctx.vm)?;
    let used: Vec<String> = sandboxes
        .iter()
        .filter_map(|s| s.meta.rec.template.clone())
        .collect();
    let templates = Store::new(&ctx.paths).list()?;
    let in_use = |full: &str| used.iter().any(|u| u == full);
    let images = Summary {
        kind: "Images",
        total_count: Some(templates.len()),
        active: Some(templates.iter().filter(|e| in_use(&e.full())).count()),
        size: templates.iter().map(|e| e.size).sum(),
        reclaimable: (templates.iter())
            .filter(|e| !in_use(&e.full()))
            .map(|e| e.size)
            .sum(),
    };
    let row = |kind, machines: &[&Sandbox]| -> Result<Summary> {
        let mut row = Summary {
            kind,
            total_count: Some(machines.len()),
            active: Some(machines.iter().filter(|s| s.is_running()).count()),
            size: 0,
            reclaimable: 0,
        };
        for s in machines {
            let used = disk_usage(&ctx.vm.data_dir(&s.machine)?);
            row.size += used;
            if !s.is_running() {
                row.reclaimable += used;
            }
        }
        Ok(row)
    };
    let (builders, users): (Vec<&Sandbox>, Vec<_>) =
        (sandboxes.iter()).partition(|s| name::is_internal(s.name()));
    let containers = row("Containers", &users)?;
    let kits = Summary {
        kind: "Kit Registry Cache",
        total_count: None,
        active: None,
        size: disk_usage(&ctx.paths.kit_cache()),
        reclaimable: 0,
    };
    let mut summaries = vec![images, containers, kits];
    // sbx has no such row, so it shows only when there is one.
    if !builders.is_empty() {
        summaries.push(row("Kit Builder", &builders)?);
    }
    let mut out = &ctx.out;
    if let Some(text) = a
        .output
        .structured(&serde_json::json!({ "summaries": summaries }))?
    {
        write!(out, "{text}")?;
        return Ok(0);
    }
    let count = |n: Option<usize>| n.map_or_else(|| "-".to_string(), |n| n.to_string());
    let lines = (summaries.iter())
        .map(|s| {
            let pct = (s.reclaimable * 100).checked_div(s.size).unwrap_or(0);
            vec![
                s.kind.to_string(),
                count(s.total_count),
                count(s.active),
                human_bytes(s.size),
                format!("{} ({pct}%)", human_bytes(s.reclaimable)),
            ]
        })
        .collect();
    write!(
        out,
        "{}",
        table(&["TYPE", "TOTAL", "ACTIVE", "SIZE", "RECLAIMABLE"], lines)
    )?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use crate::testutil::*;

    #[test]
    fn rows_for_templates_sandboxes_and_the_kit_cache() {
        let mut t = test_env(&[]);
        let disks = |name: &str, bytes: usize| {
            let d = t.ctx.paths.config.parent().unwrap().join(name);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("disk"), vec![1u8; bytes]).unwrap();
            d
        };
        let (up, down) = (disks("up", 8192), disks("down", 16384));
        let builder = disks("builder", 4096);
        t.sandboxes(&[
            ("a1", "running", &[]),
            ("a2", "stopped", &[]),
            ("_builder", "stopped", &[]),
        ]);
        let fake = t.runner();
        fake.ok(
            &["machine", "data-dir", "--name", "sbx-a1"],
            &format!("{}\n", up.display()),
        );
        fake.ok(
            &["machine", "data-dir", "--name", "sbx-a2"],
            &format!("{}\n", down.display()),
        );
        fake.ok(
            &["machine", "data-dir", "--name", "sbx-_builder"],
            &format!("{}\n", builder.display()),
        );
        t.sbt(&["df", "--json"]).unwrap();
        let v: serde_json::Value = serde_json::from_str(&t.stdout()).unwrap();
        let rows = &v["summaries"];
        assert_eq!(rows[0]["type"], "Images");
        assert_eq!(rows[0]["total_count"], 0);
        let c = &rows[1];
        assert_eq!(
            (
                c["type"].as_str(),
                c["total_count"].as_u64(),
                c["active"].as_u64()
            ),
            (Some("Containers"), Some(2), Some(1))
        );
        assert!(c["size"].as_u64().unwrap() >= 24576);
        assert!(
            c["reclaimable"].as_u64().unwrap() >= 16384
                && c["reclaimable"].as_u64() < c["size"].as_u64()
        );
        assert_eq!(rows[2]["type"], "Kit Registry Cache");
        assert!(rows[2]["total_count"].is_null());
        assert_eq!(
            (&rows[3]["type"], &rows[3]["total_count"]),
            (&"Kit Builder".into(), &1.into())
        );
        t.sbt(&["df"]).unwrap();
        let out = t.stdout();
        assert!(out.starts_with("TYPE"), "{out}");
        assert!(out.contains("Kit Registry Cache   -       -"), "{out}");
    }
}

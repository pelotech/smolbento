//! Snapshots of --help, so changes to the sbx-compatible surface are deliberate.

use clap::CommandFactory;
use smolbento::cli::Cli;

fn help(path: &[&str]) -> String {
    let mut cmd = Cli::command();
    cmd.build();
    for name in path {
        cmd = cmd
            .find_subcommand(name)
            .expect("subcommand exists")
            .clone();
    }
    cmd.render_long_help()
        .to_string()
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn help_snapshots() {
    for path in [
        vec![],
        vec!["run"],
        vec!["create"],
        vec!["exec"],
        vec!["ls"],
        vec!["inspect"],
        vec!["rm"],
        vec!["prune"],
        vec!["df"],
        vec!["cp"],
        vec!["fork"],
        vec!["settings"],
        vec!["policy"],
        vec!["secret"],
        vec!["mcp"],
        vec!["mcp", "add"],
        vec!["mcp", "ls"],
        vec!["mcp", "inspect"],
        vec!["mcp", "rm"],
        vec!["skills"],
        vec!["skills", "add"],
        vec!["skills", "import"],
        vec!["skills", "ls"],
        vec!["skills", "rm"],
        vec!["skills", "update"],
        vec!["template"],
        vec!["template", "save"],
        vec!["template", "ls"],
        vec!["template", "rm"],
        vec!["template", "load"],
        vec!["template", "prune"],
        vec!["ports"],
        vec!["port"],
        vec!["mount"],
        vec!["umount"],
        vec!["recreate"],
        vec!["volume"],
        vec!["volume", "ls"],
        vec!["volume", "rm"],
        vec!["port", "ls"],
        vec!["port", "publish"],
        vec!["port", "unpublish"],
        vec!["kit"],
        vec!["kit", "inspect"],
        vec!["kit", "validate"],
        vec!["kit", "add"],
        vec!["kit", "pack"],
        vec!["kit", "push"],
        vec!["kit", "pull"],
        vec!["kit", "mounts"],
        vec!["kit", "mounts", "ls"],
        vec!["kit", "mounts", "rm"],
        vec!["kit", "sign"],
        vec!["kit", "verify"],
        vec!["setup"],
        vec!["setup", "ssh"],
        vec!["env"],
        vec!["env", "create"],
        vec!["env", "run"],
        vec!["env", "exec"],
        vec!["env", "rm"],
    ] {
        let name = if path.is_empty() {
            "bento".to_string()
        } else {
            format!("bento-{}", path.join("-"))
        };
        insta::assert_snapshot!(name, help(&path));
    }
}

use clap::Parser;

use super::super::{Cli, Cmd, DiskSizes, SandboxOpts};
use crate::testutil::*;

#[test]
fn create_clone_mounts_the_repo_and_adds_the_remote() {
    let mut t = test_env(&[]);
    let (_d, root) = temp_repo();
    t.ctx.cwd = root.clone();
    creatable_as(&t, "claude-repo");
    t.sbt(&["create", "--clone", "claude", "."]).unwrap();
    let create = t.create_line();
    assert!(
        create.contains(&format!(
            "-v {}/.git:/run/sandbox/source:ro",
            root.display()
        )),
        "{create}"
    );
    assert!(
        create.contains(&format!("--label sbx.clone={}", root.display())),
        "{create}"
    );
    assert_eq!(
        git_config(&root, "remote.sandbox-claude-repo.uploadpack"),
        "smolbento _upload-pack claude-repo"
    );
    assert_eq!(
        git_config(&root, "remote.sandbox-claude-repo.tagOpt"),
        "--no-tags"
    );
}

#[test]
fn clone_needs_a_repo_before_smolvm_is_called() {
    let mut t = test_env(&[]);
    let err = t.sbt_err(&["create", "--clone", "claude", "."]);
    assert!(err.contains("--clone needs a git repository"), "{err}");
    assert!(!t.made("machine create"));
}

#[test]
fn clone_needs_a_workspace_path_before_smolvm_is_called() {
    let mut t = test_env(&[]);
    let err = t.sbt_err(&["create", "--clone", "claude"]);
    assert!(err.contains("--clone needs a workspace path"), "{err}");
    assert!(!t.made("machine create"));
}

#[test]
fn clone_needs_a_free_remote_before_smolvm_is_called() {
    let mut t = test_env(&[]);
    let (_d, root) = temp_repo();
    git(
        &root,
        &[
            "remote",
            "add",
            "sandbox-claude-repo",
            "https://example.com/x",
        ],
    );
    t.ctx.cwd = root;
    t.no_machine();
    let err = t.sbt_err(&["create", "--clone", "claude", "."]);
    assert!(
        err.contains("already has a remote 'sandbox-claude-repo'"),
        "{err}"
    );
    assert!(!t.made("machine create"));
}

#[test]
fn clone_create_still_works_when_a_remote_url_has_a_token() {
    // The credential warning goes to stderr (see clone::userinfo_remotes' own test); it must
    // not stop the create.
    let mut t = test_env(&[]);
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
    t.ctx.cwd = root;
    creatable_as(&t, "claude-repo");
    t.sbt(&["create", "--clone", "claude", "."]).unwrap();
    assert!(t.made("machine create"));
}

#[test]
fn a_failed_clone_create_removes_the_remote_only_when_no_machine_exists() {
    // machine create fails: no machine, so the remote is removed again.
    let mut t = test_env(&[]);
    let (_d, root) = temp_repo();
    t.ctx.cwd = root.clone();
    let fake = t.runner();
    fake.fail(&["machine", "status"], "NOT_FOUND", "vm not found");
    fake.fail(&["machine", "create"], "CREATE_FAILED", "no space left");
    assert!(t.sbt(&["create", "--clone", "claude", "."]).is_err());
    assert_eq!(git_config(&root, "remote.sandbox-claude-repo.url"), "");

    // Created but the start failed (e.g. the clone step): the machine exists, so the remote
    // stays for the next start's retry.
    let mut t = test_env(&[]);
    t.ctx.cwd = root.clone();
    let fake = t.runner();
    creatable_as(&t, "claude-repo");
    fake.fail(&["machine", "start"], "START_FAILED", "boot failed");
    assert!(t.sbt(&["create", "--clone", "claude", "."]).is_err());
    assert_eq!(
        git_config(&root, "remote.sandbox-claude-repo.url"),
        "file:///sbt/claude-repo"
    );
}

#[test]
fn a_failed_clone_create_keeps_a_remote_it_didnt_add() {
    // Left by an earlier `run --rm` of the same name, with the agent's fetched commits.
    let mut t = test_env(&[]);
    let (_d, root) = temp_repo();
    crate::workspace::clone::add_remote(&root, "claude-repo", 0).unwrap();
    t.ctx.cwd = root.clone();
    let fake = t.runner();
    fake.fail(&["machine", "status"], "NOT_FOUND", "vm not found");
    fake.fail(&["machine", "create"], "CREATE_FAILED", "no space left");
    assert!(t.sbt(&["create", "--clone", "claude", "."]).is_err());
    assert_eq!(
        git_config(&root, "remote.sandbox-claude-repo.url"),
        "file:///sbt/claude-repo"
    );
}

/// Names only, each once: `template save` lists them.
#[test]
fn create_records_the_names_of_the_users_variables() {
    let mut t = test_env(&[]);
    creatable_as(&t, "claude-proj");
    std::fs::write(t.ctx.cwd.join("vars"), "KEY=file\nB=2\n").unwrap();
    let file = t.ctx.cwd.join("vars").display().to_string();
    t.sbt(&[
        "create",
        "claude",
        ".",
        "-e",
        "KEY=arg",
        "--env-file",
        &file,
    ])
    .unwrap();
    let calls = t.ctx.vm.runner().calls();
    let create = calls.iter().find(|c| c[1] == "create").unwrap();
    assert!(create.contains(&"sbx.env-names=B,KEY".to_string()));
}

#[test]
fn create_builds_the_machine_from_the_preset() {
    let mut t = test_env(&[]);
    creatable_as(&t, "claude-proj");
    t.sbt(&[
        "create", "claude", ".", "--cpus", "2", "-m", "4g", "-e", "A=1", "-p", "8080:80",
    ])
    .unwrap();

    let ws = t.ctx.cwd.display().to_string();
    let create = t
        .ctx
        .vm
        .runner()
        .calls()
        .into_iter()
        .find(|c| c.get(1).is_some_and(|a| a == "create"))
        .unwrap();
    let pair = |flag: &str| -> Vec<String> {
        create
            .windows(2)
            .filter(|w| w[0] == flag)
            .map(|w| w[1].clone())
            .collect()
    };
    assert_eq!(pair("-n"), vec!["sbx-claude-proj"]);
    // The agent kit's image, archived in the kit cache.
    let image = pair("--image");
    assert!(
        image[0].starts_with(&t.ctx.paths.kit_cache().join("images").display().to_string()),
        "{image:?}"
    );
    assert_eq!(
        pair("-v"),
        vec![
            format!("{ws}:{ws}"),
            // Skills default to readonly: the store, shared read-only.
            format!(
                "{}:/run/sbx/skills-shared:ro",
                t.ctx.paths.skills_store().display()
            ),
            "/var/lib/docker".into(),
            "/var/lib/containerd".into()
        ]
    );
    assert_eq!(pair("--cpus"), vec!["2"]);
    assert_eq!(pair("--mem"), vec!["4096"]);
    // The user's -e first, then the sandbox's (SANDBOX_ID is a fresh UUID, kept as sbx.id).
    let mut env = pair("-e");
    let id = env.remove(2);
    let id = id.strip_prefix("SANDBOX_ID=").expect(&id);
    assert_eq!(id.len(), 36, "{id}");
    assert!(pair("--label").contains(&format!("sbx.id={id}")));
    assert_eq!(
        env,
        vec![
            "A=1".to_string(),
            "SANDBOX_NAME=claude-proj".into(),
            format!("WORKSPACE_DIR={ws}"),
            "IS_SANDBOX=1".into(),
            "SANDBOX_VM_ID=claude-proj".into(),
            // The default stand-in declares no credential, so no mode.
            "SBX_AGENT=claude".into(),
        ]
    );
    assert_eq!(pair("-p"), vec!["8080:80"]);
    assert!(pair("--label").contains(&"sbx.created=1000000".to_string()));
    assert!(pair("--label").contains(&"sbx.docker=true".to_string()));
    // Docker-in-sandbox is the shipped `docker` kit's `dockerd@1`: its volumes above, and no
    // startup hook (smolbento starts the engine: `src/sandbox/tests/start.rs`). The agent's kit,
    // then the docker kit.
    let kits = pair("--label");
    let kits = kits.iter().find(|l| l.starts_with("sbx.kits=")).unwrap();
    assert!(
        kits.ends_with(&format!(
            ",{}]",
            r#"{"name":"docker","ref":"builtin:docker","selected":[0]}"#
        )),
        "{kits}"
    );
    let uploads = t.runner().uploads();
    assert!(
        !uploads.iter().any(|(to, _)| to.contains("docker.sh")),
        "{uploads:?}"
    );
    // A host-mounted sandbox can't be forked, so it isn't started branchable.
    assert!(
        t.calls()
            .contains(&"machine start -n sbx-claude-proj".to_string())
    );
}

#[test]
fn create_on_an_existing_name_fails_before_touching_the_policy() {
    let mut t = test_env(&[]);
    t.sandboxes(&[("claude-proj", "stopped", &[])]);
    let before = std::fs::read_to_string(t.ctx.paths.policy_file()).unwrap();
    // One that differs only in case would share its files on macOS.
    for (name, want) in [
        ("claude-proj", "sandbox 'claude-proj' already exists"),
        (
            "Claude-Proj",
            "differs only in case from the existing sandbox 'claude-proj'",
        ),
    ] {
        let args = [
            "create",
            "claude",
            ".",
            "--name",
            name,
            "--deny-network",
            "evil.com",
        ];
        let err = t.sbt_err(&args);
        assert!(err.contains(want), "{err}");
    }
    assert_eq!(
        std::fs::read_to_string(t.ctx.paths.policy_file()).unwrap(),
        before
    );
    assert!(
        !t.calls()
            .iter()
            .any(|l| l.contains("create") || l.contains("start"))
    );
}

/// The request `create AGENT` makes once its kits are planned (no machine touched).
fn planned(
    t: &TestEnv,
    agent: &str,
    opts: &SandboxOpts,
) -> anyhow::Result<crate::sandbox::CreateRequest> {
    Ok(planned_kits(t, agent, opts)?.0)
}

fn planned_kits(
    t: &TestEnv,
    agent: &str,
    opts: &SandboxOpts,
) -> anyhow::Result<(crate::sandbox::CreateRequest, crate::kits::resolve::Plan)> {
    let (mut req, w) = super::kit_target(&t.ctx, &[agent.to_string()], opts, false)?;
    let quiet = crate::cli::progress::Progress::new(t.ctx.out.clone(), false, false, true);
    let plan = super::kit_plan(&t.ctx, &mut req, w, opts, &quiet)?;
    Ok((req, plan))
}

fn creatable(t: &TestEnv) {
    creatable_as(t, "claude-proj");
}

#[test]
fn t_replaces_a_kit_image() {
    let mut t = test_env(&[]);
    creatable_as(&t, "shell-proj");
    t.sbt(&["create", "shell", "-t", "alpine:3"]).unwrap();
    let create = t.create_line();
    assert!(create.contains("--image alpine:3 "), "{create}");
    // The kit stays, with its command; an image whose name isn't Docker-enabled gets no dockerd.
    assert!(create.contains(r#"sbx.kits=[{"name":"shell""#), "{create}");
    assert!(create.contains(r#"sbx.command=["bash","-l"]"#), "{create}");
    assert!(create.contains("sbx.docker=false"), "{create}");
    // Any workload kit, not only an agent.
    let mut t = kit_env();
    creatable_as(&t, "toolbox-proj");
    let kit = v2_fixture("tool-workload");
    t.sbt(&["create", &kit, "-t", "img:2"]).unwrap();
    let create = t.create_line();
    assert!(create.contains("--image img:2 "), "{create}");
}

#[test]
fn claude_without_a_key_installs_with_mode_none() {
    let mut t = test_env(&[]);
    agent_stand_in(&t, "claude", CLAUDE_STAND_IN);
    creatable(&t);
    t.sbt(&["create", "claude", "."]).unwrap();
    let create = t.create_line();
    assert!(
        create.contains("-e SBX_CRED_ANTHROPIC_MODE=none "),
        "{create}"
    );
    assert!(!create.contains("--credential"), "{create}");
    assert!(
        t.calls_of("machine exec")
            .iter()
            .any(|l| l.contains("echo mode=")),
        "the install step runs"
    );
}

#[test]
fn an_oauth_credential_binds_its_api_key() {
    let mut t = test_env(&[]);
    agent_stand_in(&t, "claude", CLAUDE_STAND_IN);
    global_secret(&t, "anthropic", "sk-ant-test");
    creatable(&t);
    t.sbt(&["create", "claude", "."]).unwrap();
    let create = t.create_line();
    assert!(
        create.contains("-e SBX_CRED_ANTHROPIC_MODE=apikey "),
        "{create}"
    );
    assert!(create.contains("api.anthropic.com"), "{create}");
    assert!(!create.contains("sk-ant-test"), "never in argv: {create}");
}

/// Creates `claude-proj` with `create_args` (the full claude stand-in), then saves it,
/// stopped, as template `t:v1`.
fn kit_template(create_args: &[&str]) -> TestEnv {
    let mut t = test_env(&[]);
    agent_stand_in(&t, "claude", CLAUDE_STAND_IN);
    creatable(&t);
    t.sbt(create_args).unwrap();
    // The create's labels, as smolvm reports them for the stopped sandbox (later replies win).
    let calls = t.ctx.vm.runner().calls();
    let create = calls
        .iter()
        .find(|c| c.get(1).is_some_and(|a| a == "create"))
        .unwrap();
    let labels: Vec<(String, String)> = create
        .windows(2)
        .filter(|w| w[0] == "--label")
        .filter_map(|w| w[1].split_once('=').map(|(k, v)| (k.into(), v.into())))
        // The end of the create changed this one.
        .filter(|(k, _): &(String, String)| k != crate::sandbox::labels::UNFINISHED)
        .collect();
    let labels: Vec<(&str, &str)> = labels
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    t.sandbox("claude-proj", "stopped", &labels);
    let r = t.runner();
    r.ok(&["pack", "create"], "");
    r.during(&["pack", "create"], |args| {
        let out = args.last().unwrap();
        std::fs::write(out, "stub").unwrap();
        std::fs::write(format!("{out}.smolmachine"), "packed").unwrap();
    });
    t.sbt(&["template", "save", "claude-proj", "t:v1"]).unwrap();
    t
}

#[test]
fn save_records_the_kits_and_args() {
    let t = kit_template(&["create", "claude", ".", "--kit-arg", "model=x"]);
    let e = crate::templates::Store::new(&t.ctx.paths)
        .find_ref("t:v1")
        .unwrap()
        .unwrap();
    assert_eq!(e.agent, "claude");
    let kits = &t.ctx.env["SMOLBENTO_AGENT_KITS_DIR"];
    assert!(
        e.kits[0]
            .reference
            .starts_with(&format!("{kits}/claude@sha256:"))
    );
    assert_eq!(e.kits[0].args.get("model").map(String::as_str), Some("x"));
    assert!(e.kits.iter().any(|k| k.reference == "builtin:docker"));
}

#[test]
fn a_kit_template_reruns_install_steps_from_the_cache() {
    let mut t = kit_template(&["create", "claude", "."]);
    let fake = t.runner();
    fake.ok(&["machine", "status"], &json("sbx-bb", "created", "bb"));
    fake.missing_until_created("sbx-bb");
    t.sbt(&[
        "create", "claude", "-t", "t:v1", "--pull", "never", "--name", "bb",
    ])
    .unwrap();
    let create = t
        .calls_of("machine create")
        .into_iter()
        .find(|l| l.contains("-n sbx-bb "))
        .unwrap();
    assert!(create.contains(" --from "), "{create}");
    assert!(!create.contains("--image"), "{create}");
    assert!(
        create.contains("-e SBX_CRED_ANTHROPIC_MODE=none "),
        "{create}"
    );
    let execs = t.calls_of("machine exec");
    assert!(
        execs
            .iter()
            .any(|l| l.contains("sbx-bb") && l.contains("echo mode=")),
        "the install step runs again: {execs:#?}"
    );
}

/// A current template of the `shell` stand-in plus `extra` records, saved as `x:v1`.
fn template_with(t: &TestEnv, extra: Vec<crate::sandbox::labels::KitRecord>) {
    let mut kits = saved_template_kits(t, "shell");
    kits.extend(extra);
    let src = t.ctx.cwd.join("x.smolmachine");
    std::fs::write(&src, "packed").unwrap();
    crate::templates::Store::new(&t.ctx.paths)
        .add(
            crate::templates::Entry {
                repository: "docker.io/library/x".into(),
                tag: "v1".into(),
                agent: "shell".into(),
                image: "img:1".into(),
                created_at: "1970-01-12T13:46:30Z".into(),
                kits,
                command: vec!["bash".into(), "-l".into()],
                ..Default::default()
            },
            &src,
        )
        .unwrap();
}

fn record(reference: &str) -> crate::sandbox::labels::KitRecord {
    crate::sandbox::labels::KitRecord {
        name: "k".into(),
        reference: reference.into(),
        provides: vec![],
        format: None,
        ..Default::default()
    }
}

#[test]
fn a_template_never_reads_a_layout_outside_the_stand_ins() {
    // A prebuilt layout anywhere else (a planted directory) isn't a kit to load as-is.
    let t = test_env(&[]);
    let planted = t.ctx.cwd.join("planted");
    std::fs::create_dir_all(&planted).unwrap();
    crate::kits::registry::fixtures::oci_layout(
        &planted,
        Some(r#"{"schemaVersion":"3","kind":"mixin"}"#),
        &[],
        "{}",
    );
    let r = crate::kits::load::pinned(
        &t.ctx,
        &planted.display().to_string(),
        true,
        None,
        None,
        &mut |_| {},
    );
    assert!(r.is_err(), "loaded a planted layout");
}

#[test]
fn a_template_drops_its_docker_kit_when_docker_is_disabled() {
    for enabled in [false, true] {
        let mut t = test_env(&[("SMOLBENTO_DOCKER", if enabled { "true" } else { "false" })]);
        let mut docker = record("builtin:docker");
        docker.name = "docker".into();
        template_with(&t, vec![docker]);
        let fake = t.runner();
        fake.ok(&["machine", "status"], &json("sbx-bb", "created", "bb"));
        fake.missing_until_created("sbx-bb");
        t.sbt(&["create", "shell", "-t", "x:v1", "--name", "bb"])
            .unwrap();
        let create = t.create_line();
        assert_eq!(create.contains("builtin:docker"), enabled, "{create}");
        let label = format!("--label sbx.docker={enabled}");
        assert!(create.contains(&label), "{create}");
    }
}

/// A template saved from a `manual` sandbox (its own kit starts dockerd) gets no shipped kit,
/// so no auto-started engine: a template's kits are the ones it recorded.
#[test]
fn a_template_with_a_manual_engine_gets_no_shipped_docker_kit() {
    let mut t = test_env(&[("SMOLBENTO_KIT_ALLOW_LOCAL_KITS", "true")]);
    v3_kit(
        &t,
        "own-dockerd",
        r#"{"schemaVersion":"3","kind":"mixin","name":"own-dockerd","capabilities":[
            {"type":"com.docker.sandbox/dockerd@1","config":{"autoStart":false}}]}"#,
        &[],
    );
    let kit = t.ctx.cwd.join("own-dockerd");
    template_with(&t, vec![record(&kit.display().to_string())]);
    let fake = t.runner();
    fake.ok(
        &["machine", "status", "-n", "sbx-bb"],
        &json("sbx-bb", "created", "bb"),
    );
    fake.missing_until_created("sbx-bb");
    t.sbt(&["create", "shell", "-t", "x:v1", "--name", "bb"])
        .unwrap();
    let create = t.create_line();
    assert!(!create.contains("builtin:docker"), "{create}");
    assert!(create.contains("--label sbx.docker=manual"), "{create}");
}

#[test]
fn pull_never_names_itself_for_a_template_kit_that_needs_a_build() {
    let mut t = test_env(&[]);
    let kit = t.ctx.cwd.join("src-kit");
    std::fs::create_dir_all(&kit).unwrap();
    std::fs::write(
        kit.join("kit.yaml"),
        "# syntax=docker/sandbox-kit:3\nschemaVersion: \"3\"\nkind: mixin\n",
    )
    .unwrap();
    template_with(&t, vec![record(&kit.display().to_string())]);
    creatable_as(&t, "bb");
    let err = t.sbt_err(&[
        "create", "shell", "-t", "x:v1", "--pull", "never", "--name", "bb",
    ]);
    assert!(err.contains("--pull never"), "{err}");
    assert!(!err.contains("--offline"), "{err}");
}

#[test]
fn template_kits_follow_kit_policy() {
    let tool = v2_fixture("tool-mixin");
    // A local kit, under --pull never, still needs kit.allowLocalKits.
    let mut t = test_env(&[("SMOLBENTO_KIT_ALLOW_LOCAL_KITS", "false")]);
    template_with(&t, vec![record(&tool)]);
    creatable_as(&t, "bb");
    let err = t.sbt_err(&[
        "create", "shell", "-t", "x:v1", "--pull", "never", "--name", "bb",
    ]);
    assert!(err.contains("local"), "{err}");
    // kit.requireSignature: a local kit is refused, and a registry kit can't be verified
    // without the registry.
    for (kit, want) in [
        (tool.as_str(), "not signed"),
        ("acme/k:1@sha256:ab", "requireSignature"),
    ] {
        let mut t = test_env(&[
            ("SMOLBENTO_KIT_ALLOW_LOCAL_KITS", "true"),
            ("SMOLBENTO_KIT_REQUIRE_SIGNATURE", "true"),
            ("SMOLBENTO_KIT_ALLOWED_SOURCES", r#"["docker.io/acme/"]"#),
        ]);
        template_with(&t, vec![record(kit)]);
        creatable_as(&t, "bb");
        let err = t.sbt_err(&[
            "create", "shell", "-t", "x:v1", "--pull", "never", "--name", "bb",
        ]);
        assert!(err.contains(want), "{kit}: {err}");
    }
}

#[test]
fn a_template_without_kit_records_is_refused_on_create() {
    let mut t = test_env(&[]);
    legacy_template(&t, "old:v1", "shell");
    // Another entry still loads.
    saved_template(&t, "new:v1", "shell");
    let err = t.sbt_err(&["create", "shell", "-t", "old:v1"]);
    assert_eq!(
        err,
        "template docker.io/library/old:v1 has no kit records or command; save it again from a new sandbox"
    );
    t.sbt(&["template", "ls"]).unwrap();
    assert!(t.stdout().contains("new"), "{}", t.stdout());
}

#[test]
fn a_built_in_name_loads_its_kit() {
    let mut t = test_env(&[]);
    creatable(&t);
    t.sbt(&["create", "claude", "."]).unwrap();
    let create = t.create_line();
    let kits = t.ctx.env["SMOLBENTO_AGENT_KITS_DIR"].clone();
    assert!(
        create.contains(&format!("{kits}/claude@sha256:")),
        "{create}"
    );
    assert!(create.contains("--label sbx.agent=claude "), "{create}");
    assert!(create.contains("sbx.command="), "{create}");
    assert!(
        create.contains("sbx.agent-file=/home/agent/.claude/CLAUDE.md"),
        "{create}"
    );
}

#[test]
fn built_in_agents_skip_the_kit_trust_checks() {
    let mut t = test_env(&[]);
    t.sbt(&["settings", "set", "kit.allowedSources", r#"["ghcr.io/x/"]"#])
        .unwrap();
    t.sbt(&["settings", "set", "kit.requireSignature", "true"])
        .unwrap();
    creatable(&t);
    t.sbt(&["create", "claude", "."]).unwrap();
    assert!(t.made("machine create"));
}

#[test]
fn a_missing_agent_kit_names_its_ref() {
    let empty = tempfile::tempdir().unwrap();
    let dir = empty.path().display().to_string();
    let mut t = test_env(&[("SMOLBENTO_AGENT_KITS_DIR", &dir)]);
    t.sbt(&["settings", "set", "kit.requireSignature", "true"])
        .unwrap();
    creatable(&t);
    let err = t.sbt_err(&["create", "claude", "."]);
    assert!(err.contains(&format!("{dir}/claude")), "{err}");
    assert!(
        !err.contains("allowedSources") && !err.contains("signature"),
        "{err}"
    );
}

#[test]
fn create_deny_network_adds_sandbox_deny_rules() {
    let mut t = test_env(&[]);
    set_policy(&t, "mode = \"balanced\"\n");
    global_github_secret(&t);
    creatable(&t);
    t.sbt(&[
        "create",
        "claude",
        ".",
        "--deny-network",
        "evil.com,10.0.0.0/8",
        "--deny-network",
        "tracker.example",
    ])
    .unwrap();

    // One sandbox-scoped rule per value, as `policy deny network --sandbox` adds them.
    assert_eq!(
        sandbox_rules(&t, "claude-proj"),
        vec![
            deny(&["evil.com"]),
            deny(&["10.0.0.0/8"]),
            deny(&["tracker.example"])
        ]
    );
    let p = crate::policy::Policy::load(&t.ctx.paths).unwrap();
    assert!(p.rules.is_empty(), "nothing global: {p:?}");

    let create = t.create_line();
    assert!(create.contains(" --deny-cidr 10.0.0.0/8 "), "{create}");
    // The sandbox keeps its mode and secrets.
    assert!(
        create.contains(" --credential gh_token=GH_TOKEN@api.github.com,github.com,"),
        "{create}"
    );
    assert!(create.contains("registry.npmjs.org"), "{create}");
    assert!(!create.contains("gh-123"));
}

#[test]
fn create_denies_host_loopback_unless_a_localhost_rule_applies() {
    let rule = "[[rules]]\nid = \"r-1\"\ndecision = \"allow\"\nresources = [\"LOCALHOST:11434\"]\n";
    for mode in ["allow-all", "balanced", "deny-all"] {
        for localhost in [false, true] {
            let mut t = test_env(&[]);
            let extra = if localhost { rule } else { "" };
            set_policy(&t, &format!("mode = \"{mode}\"\n{extra}"));
            creatable(&t);
            t.sbt(&["create", "claude", "."]).unwrap();
            let create = t.create_line();
            for cidr in ["127.0.0.0/8", "::1/128"] {
                assert_eq!(
                    create.contains(&format!(" --deny-cidr {cidr} ")),
                    !localhost,
                    "{mode}: {create}"
                );
            }
            assert_eq!(
                create.contains("--label sbx.host-access=true"),
                localhost,
                "{mode}: {create}"
            );
            // A restricted sandbox with host access gets the gateway from the start.
            if mode != "allow-all" {
                assert_eq!(
                    create.contains("--allow-cidr 100.96.0.1/32"),
                    localhost,
                    "{mode}: {create}"
                );
            }
            if !localhost {
                // Not a rule: `policy ls` doesn't show it.
                let p = crate::policy::Policy::load(&t.ctx.paths).unwrap();
                assert!(p.rules.is_empty(), "{mode}: {p:?}");
                assert!(sandbox_rules(&t, "claude-proj").is_empty(), "{mode}");
            }
        }
    }
}

#[test]
fn deny_network_is_checked_before_the_machine_is_created() {
    // A bad host: nothing is created and the policy is untouched.
    let mut t = test_env(&[]);
    let fake = t.runner();
    fake.fail(&["machine", "status"], "NOT_FOUND", "vm not found");
    let before = std::fs::read_to_string(t.ctx.paths.policy_file()).unwrap();
    let err = t
        .sbt(&[
            "create",
            "claude",
            ".",
            "--deny-network",
            "ok.com,10.0.0.0/33",
        ])
        .unwrap_err();
    assert!(format!("{err:#}").contains("--deny-network"), "{err:#}");
    assert_eq!(
        std::fs::read_to_string(t.ctx.paths.policy_file()).unwrap(),
        before
    );
    let lines = t.calls();
    assert!(!lines.iter().any(|l| l.contains("create")), "{lines:?}");

    // A host a secret bound at create uses: smolvm would keep it reachable.
    let mut t = test_env(&[]);
    global_github_secret(&t);
    let fake = t.runner();
    fake.fail(&["machine", "status"], "NOT_FOUND", "vm not found");
    let err = t.sbt_err(&["create", "claude", ".", "--deny-network", "github.com"]);
    assert!(
        err.contains(
            "can't deny github.com: sandbox claude-proj would be created with a github secret"
        ),
        "{err}"
    );
    assert!(sandbox_rules(&t, "claude-proj").is_empty());
    let lines = t.calls();
    assert!(!lines.iter().any(|l| l.contains("create")), "{lines:?}");
}

#[test]
fn a_failed_create_removes_only_its_own_deny_rules() {
    let earlier = "mode = \"allow-all\"\n[[sandboxes.claude-proj.rules]]\nid = \"r-old\"\n\
                       decision = \"deny\"\nresources = [\"old.example\"]\n";
    let mut t = test_env(&[]);
    set_policy(&t, earlier);
    let fake = t.runner();
    fake.fail(&["machine", "status"], "NOT_FOUND", "vm not found");
    fake.fail(&["machine", "create"], "CREATE_FAILED", "no space left");
    let err = t
        .sbt(&["create", "claude", ".", "--deny-network", "evil.com"])
        .unwrap_err();
    assert!(err.to_string().contains("no space left"), "{err:#}");
    assert_eq!(
        sandbox_rules(&t, "claude-proj"),
        vec![deny(&["old.example"])]
    );

    // Nothing earlier: the sandbox's entry goes away.
    let mut t = test_env(&[]);
    let fake = t.runner();
    fake.fail(&["machine", "status"], "NOT_FOUND", "vm not found");
    fake.fail(&["machine", "create"], "CREATE_FAILED", "no space left");
    assert!(
        t.sbt(&["create", "claude", ".", "--deny-network", "evil.com"])
            .is_err()
    );
    assert!(
        crate::policy::Policy::load(&t.ctx.paths)
            .unwrap()
            .sandboxes
            .is_empty()
    );

    // Created but failed to start: the machine exists, so its rules stay.
    let mut t = test_env(&[]);
    creatable(&t);
    t.runner()
        .fail(&["machine", "start"], "START_FAILED", "boot failed");
    assert!(
        t.sbt(&["create", "claude", ".", "--deny-network", "evil.com"])
            .is_err()
    );
    assert_eq!(sandbox_rules(&t, "claude-proj"), vec![deny(&["evil.com"])]);

    // No policy chosen and no terminal: create stops before adding rules, and the rollback
    // doesn't write a policy.toml either.
    let mut t = test_env(&[]);
    std::fs::remove_file(t.ctx.paths.policy_file()).unwrap();
    let fake = t.runner();
    fake.fail(&["machine", "status"], "NOT_FOUND", "vm not found");
    assert!(
        t.sbt(&["create", "claude", ".", "--deny-network", "evil.com"])
            .is_err()
    );
    assert!(!t.ctx.paths.policy_file().exists());
}

#[test]
fn create_without_path_is_mountless_and_docker_can_be_disabled() {
    let mut t = test_env(&[("SMOLBENTO_DOCKER", "false")]);
    creatable_as(&t, "shell-proj");
    t.sbt(&["create", "shell", "--cpus", "1", "-m", "1g"])
        .unwrap();
    let line = t.create_line();
    assert!(line.contains("/kits/images/"), "{line}");
    assert!(!line.contains(" -v "), "{line}");
    assert!(line.contains("--label sbx.docker=false"), "{line}");
    assert!(!line.contains("builtin:docker"), "no docker kit: {line}");
    assert!(!line.contains("--gpu"), "{line}");
    assert!(
        t.calls()
            .contains(&"machine start -n sbx-shell-proj --branchable".to_string())
    );
}

#[test]
fn explicit_template_is_kept_when_docker_is_disabled() {
    let t = test_env(&[("SMOLBENTO_DOCKER", "false")]);
    let Some(Cmd::Create(a)) = Cli::try_parse_from([
        "sbt",
        "create",
        "shell",
        "-t",
        "docker/sandbox-templates:shell-docker-0.10.0",
        "--cpus",
        "1",
        "-m",
        "1g",
    ])
    .unwrap()
    .command
    else {
        panic!("expected create");
    };
    let (req, plan) = planned_kits(&t, "shell", &a.opts).unwrap();
    assert_eq!(req.image, "docker/sandbox-templates:shell-docker-0.10.0");
    assert_eq!(
        plan.merged.dockerd,
        crate::sandbox::Engine::Off,
        "docker.enabled=false still skips dockerd"
    );
}

#[test]
fn a_saved_template_is_created_from_its_pack() {
    let t = test_env(&[]);
    let e = saved_template(&t, "chk-tpl:v1", "shell");
    let opts = SandboxOpts {
        template: Some("chk-tpl:v1".into()),
        pull: Some("never".into()),
        ..Default::default()
    };
    let (req, plan) = planned_kits(&t, "shell", &opts).unwrap();
    let pack = crate::templates::Store::new(&t.ctx.paths).pack(&e);
    assert_eq!(req.template_pack, Some(pack));
    assert_eq!(
        req.rec.template.as_deref(),
        Some("docker.io/library/chk-tpl:v1")
    );
    assert_eq!(req.image, e.image);
    assert_eq!(
        plan.workload.command.as_deref(),
        Some(e.command.as_slice()),
        "the source sandbox's command, whatever the kit's image says"
    );
    assert_eq!(
        plan.merged.dockerd,
        crate::sandbox::Engine::Off,
        "a template's engine comes from its recorded kits, not its image"
    );
}

#[test]
fn disk_sizes_come_from_the_options_and_the_docker_volume_setting() {
    let t = test_env(&[]);
    let req = planned(&t, "shell", &SandboxOpts::default()).unwrap();
    assert_eq!(
        (req.storage_gib, req.overlay_gib),
        (None, None),
        "smolvm's own sizes"
    );

    let t = test_env(&[("SMOLBENTO_SANDBOX_DISK_DOCKER_VOLUME", "40g")]);
    let req = planned(&t, "shell", &SandboxOpts::default()).unwrap();
    assert_eq!(req.storage_gib, Some(40));

    // An environment file's sizes: the larger storage size wins, and sizes round up to GiB.
    let opts = SandboxOpts {
        disk: DiskSizes {
            root: Some("24g".into()),
            docker: Some("30g".into()),
            cloned_workspace: Some("35500m".into()),
        },
        ..Default::default()
    };
    let req = planned(&t, "shell", &opts).unwrap();
    assert_eq!((req.storage_gib, req.overlay_gib), (Some(35), Some(24)));
    let opts = SandboxOpts {
        disk: DiskSizes {
            root: Some("512m".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    let req = planned(&t, "shell", &opts).unwrap();
    assert_eq!(req.overlay_gib, Some(1));
    let opts = SandboxOpts {
        disk: DiskSizes {
            root: Some("lots".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    let err = planned(&t, "shell", &opts).unwrap_err();
    assert!(err.to_string().contains("rootSize"), "{err}");
}

#[test]
fn a_template_saved_from_another_agent_is_refused() {
    let t = test_env(&[]);
    saved_template(&t, "t:v1", "shell");
    let opts = SandboxOpts {
        template: Some("t:v1".into()),
        ..Default::default()
    };
    let err = planned(&t, "claude", &opts).unwrap_err().to_string();
    assert_eq!(
        err,
        "template docker.io/library/t:v1 was saved from a shell sandbox; run it with shell"
    );
}

#[test]
fn pull_never_refuses_only_a_registry_image() {
    let t = test_env(&[]);
    let never = |template: Option<&str>| SandboxOpts {
        template: template.map(String::from),
        pull: Some("never".into()),
        ..Default::default()
    };
    let err = planned(&t, "shell", &never(Some("alpine"))).unwrap_err();
    assert_eq!(
        err.to_string(),
        "--pull never can't boot alpine: smolvm pulls a missing registry image; use a saved \
         template, a kit, or a local archive"
    );
    assert_eq!(crate::cli::exit_code(&err), 2);
    // Nothing to pull: the agent's kit is in the kit cache, and a local archive is local.
    planned(&t, "shell", &never(None)).unwrap();
    let archive = t.ctx.cwd.join("img.tar");
    std::fs::write(&archive, "").unwrap();
    planned(&t, "shell", &never(Some(archive.to_str().unwrap()))).unwrap();
}

#[test]
fn an_unsaved_template_is_still_an_image() {
    let t = test_env(&[]);
    let opts = SandboxOpts {
        template: Some("alpine".into()),
        ..Default::default()
    };
    let req = planned(&t, "shell", &opts).unwrap();
    assert_eq!(
        (req.image.as_str(), req.template_pack.is_none()),
        ("alpine", true)
    );
}

#[test]
fn create_from_a_saved_template_passes_from_and_the_label() {
    let mut t = test_env(&[]);
    let e = saved_template(&t, "chk-tpl:v1", "shell");
    let fake = t.runner();
    fake.ok(&["machine", "status"], &json("sbx-bb", "created", "bb"));
    fake.missing_until_created("sbx-bb");
    t.sbt(&["create", "shell", "-t", "chk-tpl:v1", "--name", "bb"])
        .unwrap();
    let create = t.create_line();
    let pack = crate::templates::Store::new(&t.ctx.paths).pack(&e);
    assert!(
        create.contains(&format!("--from {}", pack.display())),
        "{create}"
    );
    assert!(
        create.contains("--label sbx.template=docker.io/library/chk-tpl:v1"),
        "{create}"
    );
    assert!(!create.contains("--image"), "{create}");
}

#[test]
fn create_rejects_unknown_agents_and_bad_names() {
    let mut t = test_env(&[]);
    assert!(
        t.sbt_err(&["create", "nope"])
            .contains("unknown agent \"nope\"")
    );
    // Exact sbx text; a bare word with a tag is still an agent name.
    // A dotted bare word is a name too; only `.`, `..` and paths are kit refs.
    for w in ["alpine", "alpine:3", ".hidden", "...", ".kit.yaml"] {
        assert_eq!(t.sbt_err(&["create", w]), format!("unknown agent \"{w}\""));
    }
    assert!(
        t.sbt_err(&["create", "claude", "--name", "a_b"])
            .contains("'_'")
    );
}

#[test]
fn create_with_only_a_cached_agent_kit_prints_no_kits_section() {
    let mut t = test_env(&[("SMOLBENTO_DOCKER", "false")]);
    creatable_as(&t, "shell-proj");
    t.sbt(&[
        "create",
        "--name",
        "shell-proj",
        "shell",
        "--cpus",
        "3",
        "-m",
        "1536m",
    ])
    .unwrap();
    let kits = t.ctx.env["SMOLBENTO_AGENT_KITS_DIR"].clone();
    assert_eq!(
        t.stdout().replace(&kits, "KITS"),
        "
SANDBOX
  Name:       shell-proj
  Agent:      shell
  Workspace:  -
  Image:      from KITS/shell
  CPU:        3
  Memory:     1536 MiB

IMAGE
  ○ image — preparing…
  ✓ image — ready

SETUP
  ○ sandbox — starting…
  ✓ sandbox — started
  ○ shell — installing…
  ✓ shell — installed

  ✓ Created sandbox shell-proj
        try: bento run --name shell-proj
"
    );
}

#[test]
fn create_shows_clone_and_read_only_workspaces() {
    let mut t = test_env(&[]);
    creatable_as(&t, "claude-proj");
    let docs = t.ctx.cwd.join("docs");
    std::fs::create_dir(&docs).unwrap();
    t.sbt(&["create", "claude", ".", "docs:ro"]).unwrap();
    let ws = t.ctx.cwd.display().to_string();
    let out = t.stdout();
    assert!(
        out.contains(&format!("  Workspace:  {ws} (rw), {ws}/docs (ro)\n")),
        "{out}"
    );
}

#[test]
fn create_no_progress_prints_nothing() {
    let mut t = test_env(&[]);
    creatable(&t);
    t.sbt(&["create", "claude", ".", "--no-progress"]).unwrap();
    assert_eq!(t.stdout(), "");
}

#[test]
fn a_failed_image_pull_fails_its_step() {
    let mut t = test_env(&[]);
    creatable(&t);
    t.runner()
        .fail(&["machine", "start"], "PULL_FAILED", "no such image");
    t.sbt(&["create", "claude", "."]).unwrap_err();
    let out = t.stdout();
    assert!(
        out.ends_with("\nIMAGE\n  ○ image — preparing…\n  ✗ image — failed\n"),
        "{out}"
    );
}

#[test]
fn stop_and_start() {
    let mut t = test_env(&[]);
    t.runner().ok(
        &["machine", "status"],
        &json("sbx-claude-proj", "running", "claude-proj"),
    );
    t.sbt(&["stop", "claude-proj"]).unwrap();
    assert!(
        t.calls()
            .contains(&"machine stop -n sbx-claude-proj".to_string())
    );

    let mut t = test_env(&[]);
    t.runner().ok(
        &["machine", "status"],
        &json("sbx-claude-proj", "stopped", "claude-proj"),
    );
    t.stdout();
    t.sbt(&["start", "claude-proj"]).unwrap();
    assert!(
        t.calls()
            .contains(&"machine start -n sbx-claude-proj --branchable".to_string())
    );
    assert_eq!(
        t.stdout(),
        "  ○ claude-proj — starting…\n  ✓ Started claude-proj\n"
    );
}

#[test]
fn a_failed_start_fails_its_step() {
    let mut t = test_env(&[]);
    let fake = t.runner();
    fake.ok(
        &["machine", "status"],
        &json("sbx-claude-proj", "stopped", "claude-proj"),
    );
    fake.fail(&["machine", "start"], "BOOT_FAILED", "no hypervisor");
    let err = t.sbt(&["start", "claude-proj"]).unwrap_err();
    assert!(format!("{err:#}").contains("no hypervisor"), "{err:#}");
    assert_eq!(
        t.stdout(),
        "  ○ claude-proj — starting…\n  ✗ claude-proj — failed\n"
    );
}

#[test]
fn start_needs_a_policy() {
    let mut t = test_env(&[]);
    set_policy(&t, "");
    t.runner().ok(
        &["machine", "status"],
        &json("sbx-claude-proj", "stopped", "claude-proj"),
    );
    let err = t.sbt_err(&["start", "claude-proj"]);
    assert!(
        err.contains("no network policy chosen yet; run `bento policy init"),
        "{err}"
    );
    let started = |t: &TestEnv| t.made("machine update") || t.made("machine start");
    assert!(!started(&t));
    t.sbt(&["policy", "init", "balanced"]).unwrap();
    t.sbt(&["start", "claude-proj"]).unwrap();
    assert!(started(&t));
}

/// Stopped clone-mode sandbox `box`, whose workspace is `repo`.
fn clone_box(t: &TestEnv, repo: &std::path::Path) {
    let ws = repo.display().to_string();
    let wss = workspaces_label(&[&ws]);
    let labels = [
        ("sbx.created", "999000"),
        ("sbx.clone", ws.as_str()),
        ("sbx.workspaces", wss.as_str()),
    ];
    t.sandboxes(&[("box", "stopped", &labels)]);
}

fn remote(repo: &std::path::Path, name: &str) -> String {
    git_config(repo, &format!("remote.sandbox-{name}.url"))
}

#[test]
fn rm_prune_and_reset_remove_our_remote_but_keep_foreign_ones() {
    for cmd in [
        vec!["rm", "-f", "box"],
        vec!["prune", "-f"],
        vec!["reset", "-f"],
    ] {
        let mut t = test_env(&[]);
        let (_d, repo) = temp_repo();
        crate::workspace::clone::add_remote(&repo, "box", 0).unwrap();
        git(
            &repo,
            &[
                "remote",
                "add",
                "sandbox-other",
                "https://example.com/x.git",
            ],
        );
        clone_box(&t, &repo);
        assert!(!remote(&repo, "box").is_empty());
        t.sbt(&cmd).unwrap();
        assert_eq!(remote(&repo, "box"), "", "{cmd:?}");
        assert!(!remote(&repo, "other").is_empty(), "{cmd:?}");
    }
}

#[test]
fn rm_keeps_a_foreign_remote_of_the_same_name() {
    let mut t = test_env(&[]);
    let (_d, repo) = temp_repo();
    git(
        &repo,
        &["remote", "add", "sandbox-box", "https://example.com/x.git"],
    );
    clone_box(&t, &repo);
    t.sbt(&["rm", "-f", "box"]).unwrap();
    assert!(!remote(&repo, "box").is_empty());
}

#[test]
fn rm_succeeds_when_the_clone_workspace_is_gone() {
    let mut t = test_env(&[]);
    let gone = t.ctx.cwd.join("deleted");
    clone_box(&t, &gone);
    t.sbt(&["rm", "-f", "box"]).unwrap();
    assert!(t.made("machine delete -n sbx-box"), "{:?}", t.calls());
}

#[test]
fn rm_removes_the_remote_from_the_repo_top_when_the_subdirectory_is_gone() {
    let mut t = test_env(&[]);
    let (_d, repo) = temp_repo();
    crate::workspace::clone::add_remote(&repo, "box", 0).unwrap();
    let sub = repo.join("deleted").display().to_string();
    let top = repo.display().to_string();
    let subs = workspaces_label(&[&sub]);
    let labels = [
        ("sbx.clone", top.as_str()),
        ("sbx.workspaces", subs.as_str()),
    ];
    t.sandboxes(&[("box", "stopped", &labels)]);
    t.sbt(&["rm", "-f", "box"]).unwrap();
    assert_eq!(remote(&repo, "box"), "");
}

#[test]
fn rm_needs_force_without_a_terminal() {
    let mut t = test_env(&[]);
    t.sandboxes(&[("claude-proj", "stopped", CLAUDE_LABELS)]);
    assert!(t.sbt_err(&["rm", "claude-proj"]).contains("pass -f"));
    t.sbt(&["rm", "-f", "claude-proj"]).unwrap();
    assert!(
        t.calls()
            .contains(&"machine delete -n sbx-claude-proj -f".to_string())
    );
}

/// Kept volumes get the sandbox's last writes only from a stop.
#[test]
fn rm_stops_a_running_sandbox_with_volumes_first() {
    let volumes = r#"[{"path":"/data","disk":"/d/v"}]"#;
    for (labels, stops) in [(&[("sbx.volumes", volumes)][..], true), (&[], false)] {
        let mut t = test_env(&[]);
        t.sandboxes(&[("dev", "running", labels)]);
        t.sbt(&["rm", "-f", "dev"]).unwrap();
        let calls = t.calls();
        let at = |p: &str| calls.iter().position(|c| c.starts_with(p));
        assert_eq!(at("machine stop").is_some(), stops, "{calls:#?}");
        assert!(at("machine stop") < at("machine delete"), "{calls:#?}");
    }
}

/// Docker's data gets disks of the sandbox's own, which go with it.
/// tck: dockerd@1/storage-removed-with-sandbox
#[test]
fn docker_data_is_on_disks_that_rm_deletes() {
    let engine = tempfile::tempdir().unwrap();
    std::fs::write(engine.path().join("storage-template.ext4"), "ext4").unwrap();
    let smolvm = engine.path().join("smolvm").display().to_string();
    let mut t = test_env(&[
        ("SMOLBENTO_SMOLVM", &smolvm),
        ("SMOLBENTO_DOCKER_KEEP_ON_RECREATE", "true"),
        ("SMOLBENTO_SANDBOX_DISK_DOCKER_VOLUME", "30g"),
    ]);
    creatable_as(&t, "claude-proj");
    t.sbt(&["create", "claude", "."]).unwrap();
    let create = t.calls_of("machine create").remove(0);
    // Disk paths are hashes: no spaces.
    let words: Vec<&str> = create.split(' ').collect();
    let disks: Vec<&str> = (words.windows(2))
        .filter(|w| w[0] == "--disk")
        .map(|w| w[1])
        .collect();
    assert_eq!(disks.len(), 2, "{create}");
    assert!(!create.contains("-v /var/lib/"), "{create}");
    for d in &disks {
        assert_eq!(std::fs::metadata(d).unwrap().len(), 30 << 30, "sparse");
    }
    // A sandbox deleted behind bento's back: the next one of its name starts empty.
    // tck: dockerd@1/removed-store-not-reused
    std::fs::write(disks[0], "old images").unwrap();
    t.sbt(&["create", "claude", "."]).unwrap();
    assert_eq!(std::fs::metadata(disks[0]).unwrap().len(), 30 << 30);
    let volumes = format!(
        r#"[{{"path":"/var/lib/containerd","disk":"{}"}},{{"path":"/var/lib/docker","disk":"{}"}}]"#,
        disks[0], disks[1]
    );
    // Nothing of it outlives the sandbox, so no stop to write it out.
    t.sandboxes(&[("claude-proj", "running", &[("sbx.volumes", &volumes)])]);
    t.sbt(&["rm", "-f", "claude-proj"]).unwrap();
    assert!(!t.made("machine stop"));
    assert!(disks.iter().all(|d| !std::path::Path::new(d).exists()));
    assert_eq!(t.ctx.paths.docker_stores().read_dir().unwrap().count(), 0);
}

#[test]
fn rm_asks_on_a_terminal_and_removes_only_on_yes() {
    let mut t = test_env(&[]);
    t.sandboxes(&[("claude-proj", "stopped", CLAUDE_LABELS)]);
    let deleted = |t: &TestEnv| t.made("machine delete");
    t.answer("n\n");
    let e = sbt(&mut t.ctx, &["rm", "claude-proj"]).unwrap_err();
    assert_eq!(e.to_string(), "aborted");
    // The question goes to stderr: stdout stays clean for `--json` and pipes.
    assert_eq!(t.stdout(), "");
    assert!(!deleted(&t));
    t.answer("y\n");
    sbt(&mut t.ctx, &["rm", "claude-proj"]).unwrap();
    assert!(deleted(&t));
}

/// sbx 0.55: a yes at the prompt isn't enough for a running sandbox, and none of the others go.
#[test]
fn rm_refuses_a_running_sandbox_without_force() {
    for args in [&["rm", "idle", "busy"][..], &["rm", "--all"]] {
        let mut t = test_env(&[]);
        t.sandboxes(&[
            ("idle", "stopped", CLAUDE_LABELS),
            ("busy", "running", CLAUDE_LABELS),
        ]);
        t.answer("y\n");
        let e = sbt(&mut t.ctx, args).unwrap_err().to_string();
        assert!(
            e.starts_with("still running: busy\n  try: bento stop busy"),
            "{e}"
        );
        assert!(deletes(&t).is_empty());
    }
}

/// The agent could read secrets, or change its own policy.
#[test]
fn create_refuses_a_folder_with_smolbentos_own_files() {
    let mut t = test_env(&[]);
    let (_d, root) = temp_repo();
    t.ctx.paths.cache = root.join(".cache/smolbento");
    t.ctx.cwd = root.clone();
    creatable_as(&t, "claude-repo");
    for ws in [".", ".:ro"] {
        let e = t.sbt_err(&["create", "--name", "claude-repo", "claude", ws]);
        assert!(e.contains("smolbento's own files"), "{e}");
    }
    assert!(!t.made("machine create"));
    t.ctx
        .settings
        .set("mounts.allowSensitiveState", "true")
        .unwrap();
    t.sbt(&["create", "--name", "claude-repo", "claude", "."])
        .unwrap();
    assert!(t.made("machine create"));
}

/// CVE-2026-126139 in sbx: the agent swaps a mounted subfolder for a link, and a restart would
/// mount what it points to.
#[test]
fn start_refuses_a_mount_swapped_for_a_link() {
    let mut t = test_env(&[]);
    let (_d, root) = temp_repo();
    let sub = root.join("sub");
    std::os::unix::fs::symlink("/", &sub).unwrap();
    let list = format!("[\"{}\",\"{}:/mnt/b\"]", root.display(), sub.display());
    t.sandboxes(&[("claude-proj", "stopped", &[("sbx.workspaces", &list)])]);
    let e = t.sbt_err(&["start", "claude-proj"]);
    assert!(e.contains("now leads to /"), "{e}");
    assert!(!t.made("machine start"));
}

#[test]
fn prune_removes_only_old_stopped_sandboxes() {
    let mut t = test_env(&[]);
    t.sandboxes(&[
        ("old", "stopped", CLAUDE_LABELS),
        ("live", "running", CLAUDE_LABELS),
        ("new", "stopped", &[("sbx.created", "999990")]),
    ]);
    t.sbt(&["prune", "-f", "--filter", "until=1m"]).unwrap();
    let deletes: Vec<String> = t
        .calls()
        .into_iter()
        .filter(|l| l.contains("delete"))
        .collect();
    assert_eq!(deletes, vec!["machine delete -n sbx-old -f"]);
}

/// The question can stay open for long, and a scheduled `prune -f` can meet a create or start.
#[test]
fn prune_leaves_a_sandbox_that_is_no_longer_stopped() {
    let mut t = test_env(&[]);
    let names = ["started", "starting", "old"];
    t.sandboxes(&names.map(|n| (n, "stopped", CLAUDE_LABELS)));
    let running = t.sandbox_json_in_setup("started", "running", CLAUDE_LABELS);
    t.runner()
        .ok(&["machine", "status", "-n", "sbx-started"], &running);
    let starts = t.ctx.paths.cache.join("starts");
    let _starting = crate::config::lock(&starts.join("starting")).unwrap();
    t.sbt(&["prune", "-f"]).unwrap();
    assert_eq!(deletes(&t), ["old"]);
    let out = t.stdout();
    for n in ["started", "starting"] {
        assert!(out.contains(&format!("{n} is no longer stopped; skipped")));
    }
}

#[test]
fn rm_removes_a_sandbox_named_twice_once() {
    let mut t = test_env(&[]);
    t.sandboxes(&["a1", "b1"].map(|n| (n, "stopped", CLAUDE_LABELS)));
    t.sbt(&["rm", "-f", "b1", "b1", "a1"]).unwrap();
    assert_eq!(deletes(&t), ["b1", "a1"]);
}

/// A duration longer than the clock can count back means "older than ever": nothing is pruned,
/// rather than the subtraction wrapping into the future and pruning everything.
#[test]
fn prune_until_a_huge_duration_removes_nothing() {
    let mut t = test_env(&[]);
    t.sandboxes(&[("old", "stopped", CLAUDE_LABELS)]);
    t.sbt(&["prune", "-f", "--filter", "until=500000000000years"])
        .unwrap();
    assert!(!t.calls().iter().any(|l| l.contains("delete")));
}

/// The builder is shared by every setup on the smolvm home, and keeps their build cache: only
/// naming it (or `reset`) removes it.
#[test]
fn rm_all_and_prune_leave_the_builder() {
    let mut t = test_env(&[]);
    t.sandboxes(&[
        ("old", "stopped", CLAUDE_LABELS),
        ("_builder", "stopped", CLAUDE_LABELS),
    ]);
    t.sbt(&["prune", "-f"]).unwrap();
    t.sbt(&["rm", "--all", "-f"]).unwrap();
    let deletes: Vec<String> = t
        .calls()
        .into_iter()
        .filter(|l| l.contains("delete"))
        .collect();
    assert!(
        !deletes.iter().any(|l| l.contains("sbx-_builder")),
        "{deletes:?}"
    );
    assert!(deletes.iter().any(|l| l.contains("sbx-old")), "{deletes:?}");
}

/// Two bento setups can share one smolvm home (the e2e tests do): `rm --all` and `prune` remove
/// only this setup's sandboxes.
#[test]
fn rm_all_and_prune_leave_another_setups_sandboxes() {
    let mut t = test_env(&[]);
    t.sandboxes(&[
        ("old", "stopped", CLAUDE_LABELS),
        ("theirs", "stopped", &[("sbx.setup", "00000000")]),
    ]);
    t.sbt(&["prune", "-f"]).unwrap();
    t.sbt(&["rm", "--all", "-f"]).unwrap();
    let deletes: Vec<String> = t
        .calls()
        .into_iter()
        .filter(|l| l.contains("delete"))
        .collect();
    assert!(
        !deletes.iter().any(|l| l.contains("sbx-theirs")),
        "{deletes:?}"
    );
    assert!(deletes.iter().any(|l| l.contains("sbx-old")), "{deletes:?}");
}

/// The labels of a claude sandbox for another folder, `/other/proj`.
const OTHER_FOLDERS: &[(&str, &str)] = &[
    ("sbx.agent", "claude"),
    ("sbx.workspaces", r#"["/other/proj"]"#),
];

#[test]
fn create_refuses_a_default_name_another_folder_uses() {
    let mut t = test_env(&[]);
    t.sandboxes(&[("claude-proj", "stopped", OTHER_FOLDERS)]);
    let err = t.sbt_err(&["create", "claude", "."]);
    assert!(
        err.contains("is already used by workspace \"/other/proj\""),
        "{err}"
    );
    assert!(err.contains("such as --name claude-"), "{err}");
    assert!(!t.made("machine create"));
}

#[test]
fn auto_name_creates_under_the_suggested_name() {
    let t = test_env(&[("SMOLBENTO_SANDBOX_AUTO_NAME", "true")]);
    let suggested =
        crate::sandbox::name::suggest_name("claude", &t.ctx.cwd, |n| n == "claude-proj");
    creatable_as(&t, &suggested);
    t.sandboxes(&[("claude-proj", "stopped", OTHER_FOLDERS)]);
    let mut t = t;
    t.sbt(&["create", "claude", "."]).unwrap();
    let machine = crate::sandbox::name::machine_name(&suggested);
    assert!(
        t.made(&format!("machine create -n {machine} ")),
        "{:?}",
        t.calls()
    );
}

#[test]
fn no_input_never_prompts() {
    let mut t = test_env(&[]);
    t.answer("y\n");
    let err = t.sbt(&["--no-input", "reset"]).unwrap_err();
    assert!(err.to_string().contains("pass -f"), "{err}");
}

#[test]
fn reset_deletes_everything() {
    let mut t = test_env(&[]);
    let ls = format!(
        "[{},{}]",
        json("sbx-a1", "stopped", "a1"),
        json("sbx-b1", "stopped", "b1")
    );
    t.runner().ok(&["machine", "ls", "--json"], "[]");
    // The first list is smolbento's own state; the second, smolvm's old default.
    t.runner().once_ok(&["machine", "ls", "--json"], &ls);
    t.sbt(&["reset", "-f"]).unwrap();
    let deletes = t
        .calls()
        .into_iter()
        .filter(|l| l.contains("delete"))
        .count();
    assert_eq!(deletes, 2);
}

#[test]
fn reset_preserve_secrets_keeps_sandbox_scoped_secrets() {
    use crate::policy::Policy;
    use crate::secrets::{SecretEntry, SecretsFile, Source, scope_for};

    let mut t = test_env(&[]);
    let entry = SecretEntry {
        refresh: None,
        service: "github".into(),
        scope: scope_for(Some("a1")),
        source: Source::Keychain,
    };
    t.ctx.store.set(&entry.account(), "gh-123").unwrap();
    let mut f = SecretsFile::default();
    f.set(entry.clone());
    f.save(&t.ctx.paths).unwrap();
    set_policy(
        &t,
        "mode = \"balanced\"\n[[sandboxes.a1.rules]]\nid = \"r-1\"\ndecision = \"allow\"\n\
             resources = [\"a.com\"]\n",
    );
    t.sandboxes(&[("a1", "stopped", CLAUDE_LABELS)]);
    t.sbt(&["reset", "-f", "--preserve-secrets"]).unwrap();
    let f = SecretsFile::load(&t.ctx.paths).unwrap();
    assert_eq!(f.secrets, vec![entry.clone()]);
    assert_eq!(
        t.ctx.store.get(&entry.account()).unwrap().as_deref(),
        Some("gh-123")
    );
    assert!(Policy::load(&t.ctx.paths).unwrap().sandboxes.is_empty());
}

#[test]
fn reset_removes_smolbentos_dirs_and_its_home() {
    let mut t = test_env(&[]);
    t.sandboxes(&[]);
    let home = std::path::PathBuf::from(&t.ctx.env["HOME"]).join(".smolbento");
    for d in [
        &t.ctx.paths.config,
        &t.ctx.paths.cache,
        &t.ctx.paths.data,
        &home.join("engine/1.0.0"),
    ] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::write(d.join("x"), "x").unwrap();
    }
    t.sbt(&["reset", "-f"]).unwrap();
    for d in [
        &t.ctx.paths.config,
        &t.ctx.paths.cache,
        &t.ctx.paths.data,
        &home,
    ] {
        assert!(!d.exists(), "{} is left", d.display());
    }
}

#[test]
fn reset_keeps_a_smolvm_home_you_chose_but_removes_its_smolvm() {
    // Short, for the macOS socket check.
    let home = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::create_dir_all(home.path().join("engine/1.0.0")).unwrap();
    std::fs::write(home.path().join("notes.txt"), "mine").unwrap();
    let mut t = test_env(&[("SMOLBENTO_SMOLVM_HOME", home.path().to_str().unwrap())]);
    t.sandboxes(&[]);
    t.sbt(&["reset", "-f"]).unwrap();
    assert!(!home.path().join("engine").exists());
    assert!(home.path().join("notes.txt").exists());
}

#[test]
fn stop_rm_and_prune_print_sbxs_json() {
    let json = |t: &TestEnv| -> serde_json::Value { serde_json::from_str(&t.stdout()).unwrap() };
    let mut t = test_env(&[]);
    t.sandbox("a", "running", &[]);
    t.sbt(&["stop", "a", "--json"]).unwrap();
    assert_eq!(
        json(&t),
        serde_json::json!([{"action": "stopped", "resource": "sandbox", "name": "a"}])
    );
    t.sbt(&["stop", "a", "--format", "yaml"]).unwrap();
    assert_eq!(
        t.stdout(),
        "- action: stopped\n  resource: sandbox\n  name: a\n"
    );

    let listed = |t: &TestEnv| {
        t.sandboxes(&[("a", "stopped", CLAUDE_LABELS)]);
    };
    let mut t = test_env(&[]);
    listed(&t);
    t.sbt(&["prune", "--dry-run", "--json"]).unwrap();
    let v = json(&t);
    assert_eq!(v["would_remove"][0]["name"], "a");
    assert_eq!(v["would_remove"][0]["agent"], "claude");
    // No workspaces: sbx 0.55 leaves both keys out.
    assert!(v["would_remove"][0].get("mounts").is_none());
    assert!(v["would_remove"][0].get("workspaces").is_none());
    assert_eq!(v["skipped_unknown_stop"], serde_json::json!([]));
    // As sbx: --format describes the dry-run listing only.
    let err = t.sbt_err(&["prune", "-f", "--json"]);
    assert!(err.contains("pass --dry-run"), "{err}");
    assert!(!t.made("machine delete"));

    let mut t = test_env(&[]);
    listed(&t);
    t.sbt(&["rm", "-f", "a", "--json"]).unwrap();
    assert_eq!(
        json(&t),
        serde_json::json!([{"action": "removed", "resource": "sandbox", "name": "a"}])
    );
    // Nothing to do is an empty list, not a sentence.
    let mut t = test_env(&[]);
    t.sandboxes(&[]);
    t.sbt(&["rm", "--all", "-f", "--json"]).unwrap();
    assert_eq!(t.stdout(), "[]\n");
}

#[test]
fn rm_that_fails_partway_still_reports_what_it_removed() {
    let mut t = test_env(&[]);
    t.sandboxes(&[
        ("a", "stopped", CLAUDE_LABELS),
        ("b", "stopped", CLAUDE_LABELS),
    ]);
    t.runner().fail(
        &["machine", "delete", "-n", "sbx-b"],
        "SMOLVM_ERROR",
        "busy",
    );
    let err = t.sbt_err(&["rm", "-f", "a", "b", "--json"]);
    assert!(err.contains("busy"), "{err}");
    let v: serde_json::Value = serde_json::from_str(&t.stdout()).unwrap();
    assert_eq!(
        v,
        serde_json::json!([{"action": "removed", "resource": "sandbox", "name": "a"}])
    );
}

#[test]
fn reset_removes_the_ssh_block() {
    let mut t = test_env(&[]);
    t.sandboxes(&[]);
    let ssh = std::path::PathBuf::from(&t.ctx.env["HOME"]).join(".ssh");
    std::fs::create_dir_all(&ssh).unwrap();
    let user = "Host gh\n  User git\n";
    let block = crate::ssh::block::render("/bin/sbt", &[], ".sbx");
    std::fs::write(ssh.join("config"), format!("{block}{user}")).unwrap();
    t.sbt(&["reset", "-f"]).unwrap();
    assert_eq!(std::fs::read_to_string(ssh.join("config")).unwrap(), user);
}

/// `a` with forks `a-fork-1` and `a-fork-2`, in the given states.
fn with_forks(t: &TestEnv, a: &str, f1: &str, f2: &str) {
    let fork = [
        ("sbx.agent", "claude"),
        ("sbx.created", "999000"),
        ("sbx.fork-of", "a"),
    ];
    t.sandboxes(&[
        ("a", a, CLAUDE_LABELS),
        ("a-fork-1", f1, &fork),
        ("a-fork-2", f2, &fork),
    ]);
}

fn deletes(t: &TestEnv) -> Vec<String> {
    t.calls_of("machine delete")
        .into_iter()
        .map(|l| l.replace("machine delete -n sbx-", "").replace(" -f", ""))
        .collect()
}

#[test]
fn rm_refuses_a_parent_that_still_has_forks() {
    let mut t = test_env(&[]);
    with_forks(&t, "stopped", "stopped", "stopped");
    let err = t.sbt_err(&["rm", "-f", "a"]);
    assert!(
        err.contains("remove its forks first: a-fork-1, a-fork-2"),
        "{err}"
    );
    assert!(deletes(&t).is_empty());
}

#[test]
fn rm_deletes_forks_named_in_the_same_call_before_the_parent() {
    let mut t = test_env(&[]);
    with_forks(&t, "stopped", "stopped", "stopped");
    t.sbt(&["rm", "-f", "a", "a-fork-1", "a-fork-2"]).unwrap();
    assert_eq!(deletes(&t), vec!["a-fork-1", "a-fork-2", "a"]);
    // Named targets come from the one list, not a status call each.
    let calls = t.calls();
    assert!(!t.made("machine status"), "{calls:?}");
}

#[test]
fn rm_of_a_missing_sandbox_deletes_nothing() {
    let mut t = test_env(&[]);
    with_forks(&t, "stopped", "stopped", "stopped");
    let err = t.sbt(&["rm", "-f", "a-fork-1", "nope"]).unwrap_err();
    assert_eq!(err.to_string(), "sandbox 'nope' not found\n  try: bento ls");
    assert!(deletes(&t).is_empty());
}

#[test]
fn rm_all_deletes_forks_before_parents_and_lists_once() {
    let mut t = test_env(&[]);
    with_forks(&t, "stopped", "stopped", "stopped");
    t.sbt(&["rm", "-f", "--all"]).unwrap();
    assert_eq!(deletes(&t), vec!["a-fork-1", "a-fork-2", "a"]);
    let lists = t.calls_of("machine ls").len();
    assert_eq!(lists, 1);
}

#[test]
fn prune_skips_a_parent_whose_fork_is_running() {
    let mut t = test_env(&[]);
    with_forks(&t, "stopped", "running", "stopped");
    t.sbt(&["prune", "-f"]).unwrap();
    assert_eq!(deletes(&t), vec!["a-fork-2"]);

    let mut t = test_env(&[]);
    with_forks(&t, "stopped", "stopped", "stopped");
    t.sbt(&["prune", "-f"]).unwrap();
    assert_eq!(deletes(&t), vec!["a-fork-1", "a-fork-2", "a"]);
}

#[test]
fn prune_says_which_parents_it_skipped() {
    let mut t = test_env(&[]);
    with_forks(&t, "stopped", "running", "stopped");
    t.sbt(&["prune", "-f"]).unwrap();
    // remove() reports through the same sink, after the skips.
    assert_eq!(
        t.stdout(),
        "a has forks; skipped\nRemoved sandbox a-fork-2\n"
    );
}

#[test]
fn prune_until_keeps_a_new_fork_of_an_old_parent() {
    let mut t = test_env(&[]);
    // `fork` labels the copy with its own creation time (now), not the parent's.
    let fork = [("sbx.created", "1000000"), ("sbx.fork-of", "a")];
    t.sandboxes(&[
        ("a", "stopped", CLAUDE_LABELS),
        ("a-fork-1", "stopped", &fork),
    ]);
    t.sbt(&["prune", "-f", "--filter", "until=1m"]).unwrap();
    assert!(deletes(&t).is_empty(), "{:?}", deletes(&t));
}

#[test]
fn reset_deletes_forks_before_parents() {
    let mut t = test_env(&[]);
    with_forks(&t, "stopped", "stopped", "stopped");
    t.sbt(&["reset", "-f"]).unwrap();
    assert_eq!(deletes(&t), ["a-fork-1", "a-fork-2", "a"]);
}

#[test]
fn reset_removes_the_skills_store() {
    let mut t = test_env(&[]);
    t.sandboxes(&[]);
    let store = t.ctx.paths.skills_store();
    std::fs::create_dir_all(store.join("a")).unwrap();
    std::fs::create_dir_all(t.ctx.paths.skills_metadata()).unwrap();
    t.sbt(&["reset", "-f"]).unwrap();
    assert!(!store.exists() && !t.ctx.paths.skills_metadata().exists());
}

#[test]
fn start_clears_a_stale_unresolved_secrets_list() {
    // The egress process writes a new one; an old one would warn about secrets that resolve now.
    let mut t = test_env(&[]);
    t.runner().ok(
        &["machine", "status"],
        &json("sbx-claude-proj", "stopped", "claude-proj"),
    );
    let stale = crate::egress::unresolved_file(&t.ctx.paths, "claude-proj");
    std::fs::create_dir_all(stale.parent().unwrap()).unwrap();
    std::fs::write(&stale, "GITHUB_TOKEN\n").unwrap();
    t.sbt(&["start", "claude-proj"]).unwrap();
    assert!(!stale.exists(), "{}", stale.display());
}

/// As sbx, a port published without a host port gets a new one at each start: the one picked
/// before may have been taken while the sandbox was stopped. Explicit host ports stay.
#[test]
fn create_records_the_ports_it_picked() {
    let mut t = test_env(&[]);
    creatable_as(&t, "claude-proj");
    t.sbt(&["create", "claude", ".", "-p", "80", "-p", "8080:81"])
        .unwrap();
    let create = t.calls_of("machine create").remove(0);
    let auto = create
        .split(" --label ")
        .find_map(|kv| kv.strip_prefix("sbx.auto-ports="))
        .expect("auto ports label")
        .split(' ')
        .next()
        .unwrap()
        .to_string();
    // Only the picked one: the explicit 8080:81 isn't recorded.
    assert!(auto.ends_with(":80") && !auto.contains(','), "{auto}");
}

#[test]
fn a_start_picks_new_host_ports_for_the_picked_ones() {
    let mut t = test_env(&[]);
    t.sandbox(
        "a1",
        "stopped",
        &[("sbx.auto-ports", "40001:80,40002:53/udp")],
    );
    t.sbt(&["start", "a1"]).unwrap();
    let calls = t.calls();
    let update = calls
        .iter()
        .position(|l| l.contains("--remove-port"))
        .expect("ports replaced");
    let start = calls
        .iter()
        .position(|l| l.starts_with("machine start"))
        .unwrap();
    assert!(update < start, "{calls:#?}");
    let l = &calls[update];
    assert!(
        l.starts_with(
            "machine update -n sbx-a1 --remove-port 40001:80 --remove-port 40002:53/udp -p "
        ),
        "{l}"
    );
    let new: Vec<&str> = l
        .split(" -p ")
        .skip(1)
        .map(|s| s.split(' ').next().unwrap())
        .collect();
    assert_eq!(new.len(), 2, "{l}");
    assert!(
        new[0].ends_with(":80") && new[1].ends_with(":53/udp"),
        "{l}"
    );
    assert!(
        l.ends_with(&format!(" --label sbx.auto-ports={},{}", new[0], new[1])),
        "{l}"
    );
}

#[test]
fn create_mounts_a_target() {
    let mut t = test_env(&[]);
    creatable_as(&t, "claude-proj");
    std::fs::create_dir(t.ctx.cwd.join("data")).unwrap();
    t.sbt(&["create", "claude", ".", "data:/opt/data:ro"])
        .unwrap();
    let ws = t.ctx.cwd.display().to_string();
    let create = t.calls_of("machine create").join("\n");
    assert!(
        create.contains(&format!("-v {ws}/data:/opt/data:ro")),
        "{create}"
    );
    let out = t.stdout();
    assert!(
        out.contains(&format!(
            "  Workspace:  {ws} (rw), {ws}/data:/opt/data (ro)\n"
        )),
        "{out}"
    );
}

#[test]
fn create_refuses_a_target_on_the_primary() {
    let mut t = test_env(&[]);
    creatable_as(&t, "claude-proj");
    let e = t.sbt(&["create", "claude", ".:/work"]).unwrap_err();
    assert_eq!(
        format!("{e:#}"),
        "primary workspace is mounted at its host path (remove the target \"/work\")"
    );
    assert!(!t.made("machine create"));
}

#[test]
fn create_refuses_two_workspaces_at_one_target() {
    let mut t = test_env(&[]);
    creatable_as(&t, "claude-proj");
    for d in ["a", "b"] {
        std::fs::create_dir(t.ctx.cwd.join(d)).unwrap();
    }
    let e = t
        .sbt(&["create", "claude", ".", "a:/x", "b:/x"])
        .unwrap_err();
    assert!(
        format!("{e:#}").contains("workspace target /x given twice"),
        "{e:#}"
    );
    assert!(!t.made("machine create"));
}

#[test]
fn create_refuses_a_target_on_another_workspace() {
    let mut t = test_env(&[]);
    creatable_as(&t, "claude-proj");
    std::fs::create_dir(t.ctx.cwd.join("b")).unwrap();
    let ws = t.ctx.cwd.display().to_string();
    let e = t
        .sbt(&["create", "claude", ".", &format!("b:{ws}")])
        .unwrap_err();
    assert!(format!("{e:#}").contains("given twice"), "{e:#}");
    assert!(!t.made("machine create"));
}

#[test]
fn prune_dry_run_shows_a_target() {
    let mut t = test_env(&[]);
    let wss = r#"["/w/proj","/w/data:/opt/data:ro"]"#;
    t.sandboxes(&[(
        "a",
        "stopped",
        &[
            ("sbx.agent", "claude"),
            ("sbx.created", "999000"),
            ("sbx.workspaces", wss),
            ("sbx.host-mounts", r#"{"/home/agent/c":"/h/c"}"#),
        ],
    )]);
    t.sbt(&["prune", "--dry-run", "--json"]).unwrap();
    let v: serde_json::Value = serde_json::from_str(&t.stdout()).unwrap();
    let row = &v["would_remove"][0];
    assert_eq!(
        row["mounts"],
        serde_json::json!([
            "/w/proj:/w/proj",
            "/w/data:/opt/data:ro",
            "/h/c:/home/agent/c"
        ])
    );
    // The labels, as sbx 0.55 lists them.
    assert_eq!(
        row["workspaces"],
        serde_json::json!(["/w/proj", "/w/data:/opt/data:ro"])
    );
}

/// Git repos with one commit each, side by side in one temp dir; plain dirs for `plain`.
fn repos(names: &[&str], plain: &[&str]) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().canonicalize().unwrap();
    for n in names {
        let r = parent.join(n);
        std::fs::create_dir_all(&r).unwrap();
        crate::testgit::git(&r, &["init", "-q", "-b", "main"]);
        crate::testgit::git(
            &r,
            &[
                "-c",
                "user.name=a",
                "-c",
                "user.email=a@a",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "init",
            ],
        );
    }
    for p in plain {
        std::fs::create_dir_all(parent.join(p)).unwrap();
    }
    (dir, parent)
}

/// `create --clone claude ./api …` in `parent`, as `claude-api`.
fn clone_create(t: &mut TestEnv, parent: &std::path::Path, extra: &[&str]) -> anyhow::Result<i32> {
    t.ctx.cwd = parent.join("api");
    creatable_as(t, "claude-api");
    let mut args = vec!["create", "--clone", "claude", "."];
    args.extend(extra);
    t.sbt(&args)
}

#[test]
fn only_writable_repo_tops_are_cloned() {
    let mut t = test_env(&[]);
    let (_d, p) = repos(&["api", "web", "lib"], &["notes"]);
    clone_create(&mut t, &p, &["../web", "../lib:ro", "../notes"]).unwrap();
    let create = t.create_line();
    let d = |n: &str| p.join(n).display().to_string();
    for want in [
        format!("-v {}/.git:/run/sandbox/sources/1:ro", d("web")),
        format!("-v {} ", d("web")),
        format!("-v {}:{}:ro", d("lib"), d("lib")),
        format!("-v {}:{}", d("notes"), d("notes")),
    ] {
        assert!(create.contains(&want), "{want}\n{create}");
    }
    let label = format!("[{{\"top\":\"{}\",\"dir\":\"{}\"}}]", d("web"), d("web"));
    assert!(
        create.contains(&format!("--label sbx.clones={label}")),
        "{create}"
    );
}

#[test]
fn a_subdirectory_extra_is_a_mount() {
    let mut t = test_env(&[]);
    let (_d, p) = repos(&["api", "web"], &["web/src"]);
    clone_create(&mut t, &p, &["../web/src"]).unwrap();
    let create = t.create_line();
    let src = p.join("web/src").display().to_string();
    assert!(create.contains(&format!("-v {src}:{src}")), "{create}");
    assert!(!create.contains("sbx.clones"), "{create}");
}

#[test]
fn a_target_places_an_extra_clone() {
    let mut t = test_env(&[]);
    let (_d, p) = repos(&["api", "web"], &[]);
    clone_create(&mut t, &p, &["../web:/opt/web"]).unwrap();
    let create = t.create_line();
    assert!(create.contains("-v /opt/web "), "{create}");
    assert!(create.contains("\"dir\":\"/opt/web\""), "{create}");
}

#[test]
fn the_same_repo_twice_is_refused() {
    let mut t = test_env(&[]);
    let (_d, p) = repos(&["api"], &[]);
    crate::testgit::git(&p.join("api"), &["worktree", "add", "-q", "../api-wt"]);
    let e = clone_create(&mut t, &p, &["../api-wt"]).unwrap_err();
    assert!(
        format!("{e:#}").contains("are the same repository"),
        "{e:#}"
    );
    assert!(!t.made("machine create"));
}

#[test]
fn a_writable_folder_holding_a_clone_is_refused() {
    let mut t = test_env(&[]);
    let (_d, p) = repos(&["api", "group/web"], &[]);
    let e = clone_create(&mut t, &p, &["../group/web", "../group"]).unwrap_err();
    assert!(
        format!("{e:#}").contains("is a writable mount that contains the cloned repo"),
        "{e:#}"
    );
    assert!(!t.made("machine create"));
}

#[test]
fn a_mount_inside_a_clone_is_refused() {
    let mut t = test_env(&[]);
    let (_d, p) = repos(&["api"], &["api/data"]);
    // Read-only it overlaps the clone; writable it would also be a live part of the repo.
    let e = clone_create(&mut t, &p, &["./data:ro"]).unwrap_err();
    let api = p.join("api").display().to_string();
    assert!(
        format!("{e:#}").contains(&format!("overlaps the clone at {api}")),
        "{e:#}"
    );
    assert!(!t.made("machine create"));
}

#[test]
fn a_clone_create_adds_a_remote_to_every_repo() {
    let mut t = test_env(&[]);
    let (_d, p) = repos(&["api", "web"], &[]);
    clone_create(&mut t, &p, &["../web"]).unwrap();
    assert_eq!(
        remote(&p.join("api"), "claude-api"),
        "file:///sbt/claude-api"
    );
    assert_eq!(
        remote(&p.join("web"), "claude-api"),
        "file:///sbt/claude-api/1"
    );
}

#[test]
fn a_failed_create_removes_every_remote() {
    let mut t = test_env(&[]);
    let (_d, p) = repos(&["api", "web"], &[]);
    t.ctx.cwd = p.join("api");
    let fake = t.runner();
    fake.fail(&["machine", "status"], "NOT_FOUND", "vm not found");
    fake.fail(&["machine", "create"], "CREATE_FAILED", "no space left");
    assert!(
        t.sbt(&["create", "--clone", "claude", ".", "../web"])
            .is_err()
    );
    assert_eq!(remote(&p.join("api"), "claude-api"), "");
    assert_eq!(remote(&p.join("web"), "claude-api"), "");
}

#[test]
fn rm_removes_every_remote() {
    let mut t = test_env(&[]);
    let (_d, p) = repos(&["api", "web"], &[]);
    let (api, web) = (p.join("api"), p.join("web"));
    crate::workspace::clone::add_remote(&api, "box", 0).unwrap();
    crate::workspace::clone::add_remote(&web, "box", 1).unwrap();
    let (a, w) = (api.display().to_string(), web.display().to_string());
    let wss = workspaces_label(&[&a, &w]);
    let clones = format!("[{{\"top\":\"{w}\",\"dir\":\"{w}\"}}]");
    let labels = [
        ("sbx.created", "999000"),
        ("sbx.clone", a.as_str()),
        ("sbx.clones", clones.as_str()),
        ("sbx.workspaces", wss.as_str()),
    ];
    t.sandboxes(&[("box", "stopped", &labels)]);
    t.sbt(&["rm", "-f", "box"]).unwrap();
    assert_eq!(remote(&api, "box"), "");
    assert_eq!(remote(&web, "box"), "");
}

#[test]
fn a_writable_mount_inside_a_clone_is_refused() {
    let mut t = test_env(&[]);
    let (_d, p) = repos(&["api", "web"], &["web/src"]);
    let e = clone_create(&mut t, &p, &["../web", "../web/src:/data"]).unwrap_err();
    assert!(
        format!("{e:#}").contains("is a writable mount inside the cloned repo"),
        "{e:#}"
    );
    assert!(!t.made("machine create"));
}

#[test]
fn a_writable_mount_of_a_clones_git_dir_is_refused() {
    // A linked worktree's git dir is outside its top: the main repo's `.git`.
    let mut t = test_env(&[]);
    let (_d, p) = repos(&["main"], &[]);
    crate::testgit::git(&p.join("main"), &["worktree", "add", "-q", "../api"]);
    let e = clone_create(&mut t, &p, &["../main/.git:/g"]).unwrap_err();
    assert!(
        format!("{e:#}").contains("is a writable mount inside the cloned repo"),
        "{e:#}"
    );
}

#[test]
fn a_clone_nested_in_another_is_refused() {
    let mut t = test_env(&[]);
    let (_d, p) = repos(&["api", "api/vendor/lib"], &[]);
    let e = clone_create(&mut t, &p, &["./vendor/lib"]).unwrap_err();
    assert!(format!("{e:#}").contains("overlaps the clone at"), "{e:#}");
    assert!(!t.made("machine create"));
}

#[test]
fn a_repo_git_cant_read_is_refused_not_mounted() {
    let mut t = test_env(&[]);
    let (_d, p) = repos(&["api"], &["broken"]);
    std::fs::write(p.join("broken/.git"), "gitdir: /nonexistent\n").unwrap();
    let e = clone_create(&mut t, &p, &["../broken"]).unwrap_err();
    assert!(
        format!("{e:#}").contains("--clone needs a git repository"),
        "{e:#}"
    );
    assert!(!t.made("machine create"));
}

#[test]
fn rm_removes_every_remote_even_with_an_unreadable_clones_label() {
    let mut t = test_env(&[]);
    let (_d, p) = repos(&["api", "web"], &[]);
    let (api, web) = (p.join("api"), p.join("web"));
    crate::workspace::clone::add_remote(&api, "box", 0).unwrap();
    crate::workspace::clone::add_remote(&web, "box", 1).unwrap();
    let (a, w) = (api.display().to_string(), web.display().to_string());
    let wss = workspaces_label(&[&a, &w]);
    let labels = [
        ("sbx.created", "999000"),
        ("sbx.clone", a.as_str()),
        ("sbx.clones", "not json"),
        ("sbx.workspaces", wss.as_str()),
    ];
    t.sandboxes(&[("box", "stopped", &labels)]);
    t.sbt(&["rm", "-f", "box"]).unwrap();
    assert_eq!(remote(&web, "box"), "", "found through the workspaces");
}

#[test]
fn a_writable_folder_holding_a_read_only_workspace_is_refused() {
    let mut t = test_env(&[]);
    let (_d, p) = repos(&["api", "group/web"], &[]);
    let e = clone_create(&mut t, &p, &["../group/web:ro", "../group"]).unwrap_err();
    assert!(
        format!("{e:#}").contains("is a writable mount that contains the read-only workspace"),
        "{e:#}"
    );
    assert!(!t.made("machine create"));
}

#[test]
fn create_gpu_asks_smolvm_for_one() {
    let mut t = test_env(&[]);
    creatable_as(&t, "shell-proj");
    t.sbt(&["create", "shell", "--gpu"]).unwrap();
    let line = t.create_line();
    assert!(line.contains(" --gpu"), "{line}");
}

#[test]
fn rm_says_that_a_clones_commits_go_too() {
    for (labels, lost) in [
        (&[][..], false),
        (
            &[("sbx.clone", "/w/r"), ("sbx.workspaces", r#"["/w/r"]"#)][..],
            true,
        ),
    ] {
        let t = test_env(&[]);
        t.sandbox("a1", "stopped", labels);
        let sb = crate::sandbox::find(&t.ctx.vm, "a1").unwrap().unwrap();
        assert_eq!(super::clone_note(&[&sb]).contains("are lost"), lost);
    }
}

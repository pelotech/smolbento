use super::*;

/// The fixture has `sbx.docker=true` and no kits: `setup` starts the engine before the hooks.
#[test]
fn start_applies_network_then_starts_with_env_then_setup() {
    let vm = vm_with(&stopped());
    let mut sb = get(&vm, "claude-myrepo").unwrap();
    ensure_running(&vm, &mut sb, || Ok(plan())).unwrap();
    assert!(sb.is_running());
    let lines = vm.runner().call_lines();
    assert_eq!(
        lines[1],
        "machine update -n sbx-claude-myrepo --net --reset-allow-list"
    );
    assert_eq!(lines[2], "machine start -n sbx-claude-myrepo --branchable");
    assert!(lines[3].ends_with(&start_cmd()), "{lines:#?}");
    assert!(lines[4].ends_with(&bridge::remove_cmd()), "{lines:#?}");
    assert!(lines[5].contains("exec dockerd"), "{lines:#?}");
    assert!(lines[6].contains("/_ping"), "{lines:#?}");
    assert!(lines[7].contains("chgrp"), "{lines:#?}");
    assert_eq!(
        lines[8],
        format!(
            "machine exec --name sbx-claude-myrepo -u root -- sh -c {}",
            startup_cmd(None)
        )
    );
    assert_eq!(lines.len(), 9, "{lines:#?}");
    assert_eq!(
        vm.runner().envs(),
        vec![vec![("TOK".to_string(), "secret".to_string())]]
    );
    assert_eq!(vm.runner().removed(), vec![vec!["GONE".to_string()]]);
}

#[test]
fn a_read_only_etc_hosts_warns_and_the_start_goes_on() {
    let fake = FakeRunner::new();
    fake.ok(&["machine", "status"], &stopped());
    fake.fail(
        &root_sh("sbx-claude-myrepo", &start_cmd()),
        "EXEC_FAILED",
        "Read-only file system",
    );
    let vm = Smolvm::new(fake);
    let mut sb = get(&vm, "claude-myrepo").unwrap();
    ensure_running(&vm, &mut sb, || Ok(plan())).unwrap();
    assert!(sb.is_running());
    let lines = vm.runner().call_lines();
    assert!(
        lines.iter().any(|l| l.ends_with(&startup_cmd(None))),
        "{lines:#?}"
    );
    assert!(
        !lines.iter().any(|l| l.starts_with("machine stop")),
        "{lines:#?}"
    );
}

#[test]
fn create_creates_and_starts() {
    let req = create::CreateRequest {
        name: "claude-myrepo".into(),
        agent: "claude".into(),
        image: "img".into(),
        cpus: 1,
        memory_mib: 1024,
        created: 1,
        ..Default::default()
    };
    let fake = FakeRunner::new();
    let created = STATUS
        .replace("\"state\": \"running\"", "\"state\": \"created\"")
        .replace("\"sbx.docker\": \"true\"", "\"sbx.docker\": \"false\"");
    fake.ok(&["machine", "status"], &created);
    let vm = Smolvm::new(fake);
    let sb = create(&vm, &req, &plan(), |_| unreachable!(), &mut |_| {}).unwrap();
    assert!(sb.is_running());
    let lines = vm.runner().call_lines();
    assert!(
        lines[0].starts_with("machine create -n sbx-claude-myrepo --image img"),
        "{}",
        lines[0]
    );
    assert_eq!(
        lines[2],
        "machine update -n sbx-claude-myrepo --net --reset-allow-list"
    );
    assert_eq!(lines[3], "machine start -n sbx-claude-myrepo --branchable");
    assert_eq!(
        lines.len(),
        7,
        "no dockerd for a non-docker sandbox: {lines:?}"
    );
    assert!(lines[6].ends_with(&startup_cmd(None)), "{lines:?}");
}

#[test]
fn an_install_grant_is_served_only_while_the_install_hooks_run() {
    let both = r#"{"install":{"sign":["git"]},"runtime":{"sign":null}}"#;
    let runtime = r#"{"runtime":{"sign":null}}"#;
    for (tag, grant, want) in [
        ("both", both, [true, true, false, false]),
        ("runtime", runtime, [false; 4]),
    ] {
        let name = format!("agent-{}-first-{tag}", std::process::id());
        let label = serde_json::to_string(grant).unwrap();
        let status = STATUS
            .replace("\"state\": \"running\"", "\"state\": \"created\"")
            .replace("\"sbx.docker\": \"true\"", "\"sbx.docker\": \"false\"")
            .replace(
                "\"sbx.name\": \"claude-myrepo\"",
                &format!("\"sbx.name\": \"{name}\", \"sbx.ssh-agent\": {label}"),
            );
        let fake = FakeRunner::new();
        fake.ok(&["machine", "status"], &status);
        let (seen, probe) = crate::testutil::socket_probe(bridge::agent_socket(&name));
        fake.during(&["machine", "exec"], move |args| {
            let script = args.last().unwrap();
            if ["install-1", "install-2", "files-1", "context-1"]
                .iter()
                .any(|w| script == &format!("echo {w}"))
            {
                probe();
            }
        });
        let vm = Smolvm::new(fake);
        let (_dir, paths) = crate::config::test_paths();
        let mut plan = kit_plan(&[]);
        plan.kit.as_mut().unwrap().agent_backing = Some(crate::ssh_agent::filter::Backing::new(
            &paths,
            &Default::default(),
        ));
        let sb = create(
            &vm,
            &request(),
            &plan,
            |_| Ok(plan.network.clone()),
            &mut |_| {},
        )
        .unwrap();
        assert!(sb.meta.ssh_agent.is_some());
        assert_eq!(*seen.borrow(), want, "{tag}");
        assert!(!bridge::agent_socket(&name).exists(), "{tag}");
    }
}

/// An install-only grant ends with the install phase (`tck: ssh-agent@1/phase-scoped`): the guest
/// socket smolvm mounts is unmounted and removed once the install hooks are done, so a connection to it fails
/// instead of reaching a host that refuses it. A runtime grant keeps it.
#[test]
fn an_install_only_grant_closes_the_guest_socket_after_the_install_hooks() {
    let close = exec_line(
        "root",
        &format!(
            "{}umount -l /run/ssh-agent.sock; rm -f /run/ssh-agent.sock",
            crate::util::MOUNT_SH
        ),
    );
    for (grant, closed) in [
        (r#"{"install":{"sign":null}}"#, true),
        (
            r#"{"install":{"sign":null},"runtime":{"sign":null}}"#,
            false,
        ),
    ] {
        let label = serde_json::to_string(grant).unwrap();
        let status = STATUS
            .replace("\"state\": \"running\"", "\"state\": \"created\"")
            .replace("\"sbx.docker\": \"true\"", "\"sbx.docker\": \"false\"")
            .replace(
                "\"sbx.name\": \"claude-myrepo\"",
                &format!("\"sbx.name\": \"claude-myrepo\", \"sbx.ssh-agent\": {label}"),
            );
        let fake = FakeRunner::new();
        fake.ok(&["machine", "status"], &status);
        let vm = Smolvm::new(fake);
        let plan = kit_plan(&[]);
        create(
            &vm,
            &request(),
            &plan,
            |_| Ok(plan.network.clone()),
            &mut |_| {},
        )
        .unwrap();
        let lines = vm.runner().call_lines();
        if closed {
            let install = position(&lines, "install 2", |l| {
                *l == exec_line("agent", "echo install-2")
            });
            let closed_at = position(&lines, "close", |l| *l == close);
            assert!(install < closed_at, "{lines:#?}");
        } else {
            assert!(!lines.contains(&close), "{grant}: {lines:#?}");
        }
    }
}

#[test]
fn an_open_network_has_no_install_rules_to_close() {
    // allow-all: the machine runs with no allow list, which smolvm can't change live, and with
    // nothing to close.
    let vm = created_vm();
    let plan = StartPlan {
        network: NetworkSpec::Open,
        ..kit_plan(&[])
    };
    create(
        &vm,
        &request(),
        &plan,
        |_| Ok(NetworkSpec::Open),
        &mut |_| {},
    )
    .unwrap();
    let lines = vm.runner().call_lines();
    let start = position(&lines, "start", |l| l.starts_with("machine start"));
    assert!(
        !lines[start..]
            .iter()
            .any(|l| l.starts_with("machine update")),
        "{lines:#?}"
    );
}

/// tck: sbx@1/honors-image-user, lifecycle@1/default-users. What root left in the image user's
/// home (smolbento's own install steps, kit files, agent context; not only kit hooks) goes back
/// to that user once, after the last root write; with nothing run as root, nothing is handed back.
#[test]
fn the_image_users_home_is_handed_back_once_after_every_root_write() {
    let hand_back = exec_line("root", &crate::kits::guest::home_to_user("somebody"));
    let lines = |steps: KitSteps| {
        let vm = created_vm();
        let mut plan = kit_plan(&[]);
        plan.kit.as_mut().unwrap().steps = KitSteps {
            home_owner: Some("somebody".into()),
            ..steps
        };
        create(&vm, &request(), &plan, |_| Ok(restricted(&[])), &mut |_| {}).unwrap();
        vm.runner().call_lines()
    };
    let smolbento_step = InstallStep {
        kit: None,
        ..hook(1, None, "echo bundled-skills")
    };
    let all = lines(KitSteps {
        install: vec![smolbento_step.clone()],
        context: vec!["echo context-1".into()],
        ..Default::default()
    });
    let context = position(&all, "context", |l| {
        *l == exec_line("root", "echo context-1")
    });
    let back = position(&all, "hand-back", |l| *l == hand_back);
    assert!(context < back, "{all:#?}");
    assert_eq!(all.iter().filter(|l| **l == hand_back).count(), 1);
    for only in [
        KitSteps {
            install: vec![smolbento_step],
            ..Default::default()
        },
        KitSteps {
            files: vec!["echo files-1".into()],
            ..Default::default()
        },
    ] {
        assert!(lines(only).contains(&hand_back));
    }
    let as_user = lines(KitSteps {
        install: vec![hook(1, Some("somebody"), "echo mine")],
        ..Default::default()
    });
    assert!(!as_user.contains(&hand_back), "{as_user:#?}");
}

#[test]
fn create_runs_kit_steps_in_lifecycle_order() {
    let vm = created_vm();
    let dropped = std::cell::RefCell::new(Vec::new());
    create(
        &vm,
        &request(),
        &kit_plan(&[]),
        |ids| {
            dropped.borrow_mut().extend_from_slice(ids);
            Ok(restricted(&["api.example.com"]))
        },
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(*dropped.borrow(), vec!["r-npm".to_string()]);
    let lines = vm.runner().call_lines();
    let start = position(&lines, "start", |l| l.starts_with("machine start"));
    let hosts = position(&lines, "hosts", |l| l.ends_with(&start_cmd()));
    let install1 = position(&lines, "install 1", |l| {
        *l == exec_line("root", "echo install-1")
    });
    let install2 = position(&lines, "install 2", |l| {
        *l == exec_line("agent", "echo install-2")
    });
    let update = position(&lines, "post-install update", |l| {
        l.starts_with("machine update")
            && l.contains("--allow-host-pattern api.example.com")
            && !l.contains("registry.npmjs.org")
    });
    let files = position(&lines, "files", |l| *l == exec_line("root", "echo files-1"));
    let context = position(&lines, "context", |l| {
        *l == exec_line("root", "echo context-1")
    });
    let startup_d = position(&lines, "startup.d cp", |l| {
        l.starts_with("machine cp ")
            && l.ends_with(&format!("{MACHINE}:/etc/smolbento/startup.d/01-k.sh"))
    });
    let runner = exec_line("root", &startup_cmd(None));
    assert!(
        start < hosts
            && hosts < install1
            && install1 < install2
            && install2 < update
            && update < files
            && files < context
            && context < startup_d,
        "{lines:#?}"
    );
    assert_eq!(lines.last().unwrap(), &runner, "{lines:#?}");
    assert_eq!(
        lines.iter().filter(|l| **l == runner).count(),
        1,
        "only after the kit files: {lines:#?}"
    );
    // R11: the post-install update replaces the whole list, so the CIDRs smolvm resolved
    // for the install host go with it.
    assert!(
        lines[update].contains("--reset-allow-list"),
        "{}",
        lines[update]
    );
    assert!(
        !lines.iter().any(|l| l.contains("machine stop")),
        "{lines:#?}"
    );
    let uploads: std::collections::BTreeMap<String, String> =
        vm.runner().uploads().into_iter().collect();
    let at = |p: &str| uploads.get(&format!("{MACHINE}:{p}")).cloned();
    assert_eq!(
        at("/etc/smolbento/startup.d/01-k.sh").as_deref(),
        Some("echo startup")
    );
    assert_eq!(
        at(guest::STARTUP_PATH).as_deref(),
        Some(guest::STARTUP_RUNNER)
    );
    assert_eq!(at("/etc/smolbento/kits"), None, "no guest kits record");
    assert!(
        lines[startup_d..]
            .iter()
            .any(|l| l.contains("chmod 755 '/etc/smolbento/startup'")),
        "{lines:#?}"
    );
}

/// tck: lifecycle@1/install-before-entrypoint, lifecycle@1/files-before-entrypoint,
/// git-identity@1/global-defaults, agent-context@2/materialized, agent-skill@1/before-launch:
/// a v3 workload boots waiting (`create.rs` tests its boot command), and the start releases it
/// after the install hooks, files, agent context and startup hooks (the bundled skills and git
/// identity are install steps).
#[test]
fn the_workload_starts_after_the_kit_steps() {
    let vm = created_vm();
    let drop_rules = |_: &[String]| Ok(restricted(&["api.example.com"]));
    create(&vm, &request(), &kit_plan(&[]), drop_rules, &mut |_| {}).unwrap();
    let lines = vm.runner().call_lines();
    let released = position(&lines, "release", |l| {
        l.starts_with("machine exec") && l.contains("/run/smolbento/ready")
    });
    let context = position(&lines, "context", |l| {
        *l == exec_line("root", "echo context-1")
    });
    assert!(context < released, "{lines:#?}");
    assert_eq!(
        released,
        lines.len() - 1,
        "after the startup hooks: {lines:#?}"
    );
}

/// smolvm sets a binding's placeholder in the workload's environment at every start, value or
/// not, so an install-only credential's binding goes before the restart.
/// tck: credential@1/sentinel-phase-scoped
#[test]
fn install_only_credentials_restart_the_machine_without_them() {
    let vm = created_vm();
    create(
        &vm,
        &request(),
        &kit_plan(&["TOK"]),
        |_| Ok(restricted(&["api.example.com"])),
        &mut |_| {},
    )
    .unwrap();
    let lines = vm.runner().call_lines();
    let install2 = position(&lines, "install 2", |l| {
        *l == exec_line("agent", "echo install-2")
    });
    let stop = position(&lines, "stop", |l| l.starts_with("machine stop"));
    let restart = lines
        .iter()
        .rposition(|l| l.starts_with("machine start"))
        .unwrap();
    let unbind = position(&lines, "unbind", |l| {
        *l == format!("machine credentials remove -n {MACHINE} tok")
    });
    let files = position(&lines, "files", |l| *l == exec_line("root", "echo files-1"));
    assert!(
        install2 < stop && stop < unbind && unbind < restart && restart < files,
        "{lines:#?}"
    );
    // The network without the install rules goes once, to the stopped machine, by `start`.
    let updates: Vec<usize> = (install2..restart)
        .filter(|&i| lines[i].starts_with("machine update"))
        .collect();
    assert!(
        updates.len() == 1 && stop < updates[0] && lines[updates[0]].contains("api.example.com"),
        "{lines:#?}"
    );
    assert!(
        lines[restart..files]
            .iter()
            .any(|l| l.ends_with(&start_cmd())),
        "setup runs again: {lines:#?}"
    );
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.ends_with(&startup_cmd(None)))
            .count(),
        1,
        "not on the restart either: {lines:#?}"
    );
    let envs = vm.runner().envs();
    let removed = vm.runner().removed();
    assert_eq!(envs.len(), 2);
    assert!(
        envs[0].iter().any(|(k, _)| k == "TOK"),
        "the first start has it"
    );
    assert!(!envs[1].iter().any(|(k, _)| k == "TOK"), "{:?}", envs[1]);
    assert!(envs[1].iter().any(|(k, _)| k == "KEEP"));
    assert!(removed[1].contains(&"TOK".to_string()), "{:?}", removed[1]);
}

#[test]
fn a_failed_install_hook_removes_the_sandbox() {
    let vm = created_vm();
    let stderr: Vec<String> = (1..=25).map(|i| format!("line {i}")).collect();
    vm.runner().fail(
        &root_sh(MACHINE, "echo install-1"),
        "EXEC_FAILED",
        &stderr.join("\n"),
    );
    let err = create(
        &vm,
        &request(),
        &kit_plan(&[]),
        |_| panic!("install rules stay until the hooks succeed"),
        &mut |_| {},
    )
    .unwrap_err();
    assert_eq!(
        format!("{err:#}"),
        format!(
            "the first start failed (the sandbox was removed): kit k install hook 1 failed:\n{}",
            stderr[5..].join("\n")
        )
    );
    let lines = vm.runner().call_lines();
    assert_eq!(
        lines.last().unwrap(),
        &format!("machine delete -n {MACHINE} -f")
    );
    assert!(!lines.iter().any(|l| l.contains("install-2")), "{lines:#?}");
}

#[test]
fn failing_to_drop_the_install_rules_or_write_files_removes_the_sandbox() {
    let vm = created_vm();
    let err = create(
        &vm,
        &request(),
        &kit_plan(&[]),
        |_| anyhow::bail!("policy.toml: permission denied"),
        &mut |_| {},
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").starts_with("the first start failed (the sandbox was removed): "),
        "{err}"
    );
    assert!(format!("{err:#}").contains("permission denied"), "{err:#}");
    assert_eq!(
        vm.runner().call_lines().last().unwrap(),
        &format!("machine delete -n {MACHINE} -f")
    );

    let vm = created_vm();
    vm.runner()
        .fail(&["machine", "cp"], "CP_FAILED", "no space left");
    let err = create(
        &vm,
        &request(),
        &kit_plan(&[]),
        |_| Ok(restricted(&["api.example.com"])),
        &mut |_| {},
    )
    .unwrap_err();
    assert!(
        err.to_string().starts_with("the first start failed")
            && format!("{err:#}").contains("no space left"),
        "{err:#}"
    );
    assert_eq!(
        vm.runner().call_lines().last().unwrap(),
        &format!("machine delete -n {MACHINE} -f")
    );
}

#[test]
fn a_removed_sandboxs_error_keeps_the_smolvm_error_for_its_hint() {
    // Every Docker-enabled sandbox takes the kit path: without the smolvm error in the chain,
    // a missing hypervisor at the first start prints no hint.
    let vm = created_vm();
    vm.runner().fail(
        &["machine", "start"],
        "HYPERVISOR_UNAVAILABLE",
        "no available backend",
    );
    let err = create(
        &vm,
        &request(),
        &kit_plan(&[]),
        |_| unreachable!(),
        &mut |_| {},
    )
    .unwrap_err();
    let text = format!("{err:#}");
    assert!(
        text.ends_with("(the sandbox was removed): smolvm: no available backend"),
        "{text}"
    );
    let smolvm = err
        .chain()
        .find_map(|e| e.downcast_ref::<crate::smolvm::SmolvmError>())
        .expect("the smolvm error is still in the chain");
    assert!(smolvm.hint().is_some());
}

#[test]
fn a_failed_first_start_without_install_hooks_says_so_neutrally() {
    // Like a default Docker sandbox: the docker kit has no install hooks.
    let vm = created_vm();
    vm.runner()
        .fail(&["machine", "cp"], "CP_FAILED", "no space left");
    let mut plan = kit_plan(&[]);
    let kit = plan.kit.as_mut().unwrap();
    kit.steps.install.clear();
    kit.steps.install_rules.clear();
    let err = create(&vm, &request(), &plan, |_| unreachable!(), &mut |_| {}).unwrap_err();
    assert!(
        format!("{err:#}").starts_with("the first start failed (the sandbox was removed): ")
            && format!("{err:#}").contains("no space left"),
        "{err:#}"
    );
}

#[test]
fn a_failing_startup_hook_at_create_warns_and_keeps_the_sandbox_running() {
    let vm = created_vm();
    failing_startup(vm.runner(), MACHINE, 1);
    let sb = create(
        &vm,
        &request(),
        &kit_plan(&[]),
        |_| Ok(restricted(&["api.example.com"])),
        &mut |_| {},
    )
    .unwrap();
    // sbx 0.51: a warning, and the sandbox stays up for its agent.
    assert_eq!(sb.state, MachineState::Running);
    let lines = vm.runner().call_lines();
    assert!(
        !lines
            .iter()
            .any(|l| l.starts_with("machine stop") || l.starts_with("machine delete")),
        "{lines:#?}"
    );
    assert!(
        lines.last().unwrap().ends_with(&startup_log_tail_cmd()),
        "{lines:#?}"
    );
}

#[test]
fn a_failed_hook_with_no_stderr_reports_its_stdout() {
    let vm = created_vm();
    vm.runner().on(
        &root_sh(MACHINE, "echo install-1"),
        crate::smolvm::Output {
            code: 2,
            stdout: "resolving\nE: package not found\n".into(),
            stderr: String::new(),
        },
    );
    let err = create(
        &vm,
        &request(),
        &kit_plan(&[]),
        |_| unreachable!(),
        &mut |_| {},
    )
    .unwrap_err();
    assert_eq!(
        format!("{err:#}"),
        "the first start failed (the sandbox was removed): kit k install hook 1 failed:\n\
         resolving\nE: package not found"
    );
}

#[test]
fn a_failed_first_start_of_a_kit_sandbox_removes_it() {
    let vm = created_vm();
    vm.runner()
        .fail(&["machine", "start"], "EXEC_FAILED", "boot: busy");
    let err = create(
        &vm,
        &request(),
        &kit_plan(&[]),
        |_| unreachable!(),
        &mut |_| {},
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").starts_with("the first start failed (the sandbox was removed): "),
        "{err:#}"
    );
    assert!(format!("{err:#}").contains("boot: busy"), "{err:#}");
    let lines = vm.runner().call_lines();
    assert_eq!(
        lines.last().unwrap(),
        &format!("machine delete -n {MACHINE} -f")
    );
    assert!(!lines.iter().any(|l| l.contains("install-1")), "{lines:#?}");
}

/// A sandbox with a display grant: the start's port is recorded, and the session starts before
/// the engine and the startup steps, so before the workload. An image with no compositor fails
/// the start by the capability's name.
/// tck: display@1/session-usable, display@1/required-unsatisfiable-refused
#[test]
fn a_display_grant_starts_its_session_on_every_start() {
    let status = stopped().replace(
        "\"sbx.docker\"",
        "\"sbx.display\": \"true\", \"sbx.docker\"",
    );
    let shown = StartPlan {
        display_port: Some(5901),
        ..plan()
    };
    let vm = vm_with(&status);
    let mut sb = get(&vm, "claude-myrepo").unwrap();
    assert!(sb.meta.rec.display);
    ensure_running(&vm, &mut sb, || Ok(shown.clone())).unwrap();
    let lines = vm.runner().call_lines();
    assert_eq!(
        lines[3],
        "machine update -n sbx-claude-myrepo --label sbx.display-port=5901"
    );
    let devices = lines.iter().position(|l| l.contains("mknod")).unwrap();
    assert!(lines[devices].contains("-u root"), "{lines:#?}");
    assert!(
        lines[devices].ends_with(&format!("sh {}", sh_quote("agent"))),
        "for the session user: {lines:#?}"
    );
    assert!(lines[devices + 1].contains("-u agent"), "{lines:#?}");
    assert!(
        lines[devices + 1].contains("LIBSEAT_BACKEND=noop"),
        "{lines:#?}"
    );
    assert!(lines[devices + 2].contains("exec dockerd"), "{lines:#?}");

    let fake = FakeRunner::new();
    fake.ok(&["machine", "status"], &status);
    fake.ok(
        &root_sh("sbx-claude-myrepo", &display::devices_cmd("agent")),
        "no-compositor\n",
    );
    let vm = Smolvm::new(fake);
    let mut sb = get(&vm, "claude-myrepo").unwrap();
    let e = ensure_running(&vm, &mut sb, || Ok(shown.clone())).unwrap_err();
    assert!(
        format!("{e:#}").contains("com.docker.sandbox/display@1: the image has no compositor"),
        "{e:#}"
    );
}

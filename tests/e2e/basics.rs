use super::*;
use crate::bridge_agent::unit_files;

#[test]
#[ignore = "boots real VMs; run with `just e2e`"]
pub(crate) fn lifecycle_exec_and_same_path_mount() {
    let e = E2e::new("life");
    e.create_alpine_offline();
    assert_eq!(e.state(), "running");

    std::fs::write(e.workspace().join("from-host"), "hello").unwrap();
    assert_eq!(e.ok(&["exec", &e.name, "cat", "from-host"]), "hello");
    e.sh_ok(&e.name, "echo back > from-guest");
    assert_eq!(
        std::fs::read_to_string(e.workspace().join("from-guest")).unwrap(),
        "back\n"
    );
    assert_eq!(e.ok(&["exec", &e.name, "id", "-un"]).trim(), "agent");
    assert_eq!(
        e.ok(&["exec", "--privileged", &e.name, "id", "-un"]).trim(),
        "root"
    );
    // A plain exec is streamed: output past smolvm's 11 MiB buffered cap arrives whole, and the
    // command's exit status is bento's.
    let big = e.ok(&["exec", &e.name, "head", "-c", "12000000", "/dev/zero"]);
    assert_eq!(big.len(), 12_000_000);
    let out = e.sh(&e.name, "echo to-err >&2; exit 7");
    assert_eq!(out.status.code(), Some(7));
    assert_eq!(err_text(&out), "to-err\n");

    e.ok(&["stop", &e.name]);
    assert_eq!(e.state(), "stopped");
    e.ok(&["rm", "-f", &e.name]);
    assert_eq!(e.state(), "absent");
}

/// What a sandbox creates in the workspace has the same permissions on the host.
#[test]
#[ignore = "boots real VMs; run with `just e2e`"]
pub(crate) fn workspace_files_keep_their_mode_on_the_host() {
    use std::os::unix::fs::PermissionsExt;
    let e = E2e::new("mode");
    e.create_alpine_offline();
    e.sh_ok(
        &e.name,
        "(umask 022; echo a > plain; mkdir dir); (umask 077; echo a > private; mkdir private-dir); \
         echo a > script; chmod 755 script",
    );
    let modes = ["plain", "dir", "private", "private-dir", "script"].map(|name| {
        let meta = std::fs::metadata(e.workspace().join(name)).unwrap();
        format!("{name} {:o}", meta.permissions().mode() & 0o777)
    });
    assert_eq!(
        modes,
        [
            "plain 644",
            "dir 755",
            "private 600",
            "private-dir 700",
            "script 755"
        ]
    );
}

#[test]
#[ignore = "boots real VMs; run with `just e2e`"]
pub(crate) fn run_attaches_then_stops_when_the_last_session_ends() {
    let e = E2e::new("run");
    e.create_alpine();
    let out = e.ok(&["run", "--name", &e.name, "--", "-c", "echo hello-from-run"]);
    assert!(out.contains("hello-from-run"), "{out}");
    assert_eq!(e.state(), "stopped");
}

#[test]
#[ignore = "boots real VMs; run with `just e2e`"]
pub(crate) fn cp_round_trip() {
    let e = E2e::new("cp");
    e.create_alpine_offline();
    let src = e.dir.path().join("src.txt");
    std::fs::write(&src, "copied").unwrap();
    e.ok(&[
        "cp",
        src.to_str().unwrap(),
        &format!("{}:/tmp/in.txt", e.name),
    ]);
    let back = e.dir.path().join("back.txt");
    e.ok(&[
        "cp",
        &format!("{}:/tmp/in.txt", e.name),
        back.to_str().unwrap(),
    ]);
    assert_eq!(std::fs::read_to_string(Path::new(&back)).unwrap(), "copied");

    // Permissions go along, both ways; a missing directory isn't made.
    let mode = |p: &Path, m: Option<u32>| {
        use std::os::unix::fs::PermissionsExt;
        if let Some(m) = m {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        }
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    };
    for (m, name) in [(0o755, "script"), (0o600, "key")] {
        mode(&src, Some(m));
        let (guest, out) = (format!("{}:/tmp/{name}", e.name), e.dir.path().join(name));
        e.ok(&["cp", src.to_str().unwrap(), &guest]);
        e.ok(&["cp", &guest, out.to_str().unwrap()]);
        assert_eq!(mode(&out, None), m, "{name}");
    }
    let typo = format!("{}:/tpm/f", e.name);
    let out = e.sbt(&["cp", src.to_str().unwrap(), &typo]);
    assert!(!out.status.success());

    // A file copied to a directory goes inside it, both ways.
    let (dir, guest) = (e.dir.path().join("dir"), format!("{}:/tmp", e.name));
    std::fs::create_dir(&dir).unwrap();
    e.ok(&["cp", src.to_str().unwrap(), &guest]);
    e.ok(&["cp", &format!("{guest}/src.txt"), dir.to_str().unwrap()]);
    assert_eq!(
        std::fs::read_to_string(dir.join("src.txt")).unwrap(),
        "copied"
    );

    // A directory copies in like `cp -r`.
    let tree = e.dir.path().join("tree");
    std::fs::create_dir_all(tree.join("sub")).unwrap();
    std::fs::write(tree.join("sub/f"), "nested").unwrap();
    e.ok(&[
        "cp",
        tree.to_str().unwrap(),
        &format!("{}:/tmp/tree", e.name),
    ]);
    assert_eq!(e.ok(&["exec", &e.name, "cat", "/tmp/tree/sub/f"]), "nested");

    // And copies back out, through an archive (smolvm's cp downloads single files only).
    let out = e.dir.path().join("out");
    e.ok(&[
        "cp",
        &format!("{}:/tmp/tree", e.name),
        out.to_str().unwrap(),
    ]);
    assert_eq!(
        std::fs::read_to_string(out.join("sub/f")).unwrap(),
        "nested"
    );
}

#[test]
#[ignore = "runs bento diagnose against smolvm; run with `just e2e`"]
pub(crate) fn diagnose_passes() {
    let e = E2e::new("diag");
    let out = e.ok(&["diagnose"]);
    assert!(!out.contains("FAIL"), "{out}");
}

#[test]
#[ignore = "downloads and runs the pinned smolvm; run with `just e2e`"]
pub(crate) fn the_pinned_smolvm_runs_from_smolbentos_home() {
    // Even when the run picks its own smolvm (`SMOLBENTO_SMOLVM`), this checks the pinned one.
    let out = smolvm_command()
        .arg("--version")
        .env_remove("SMOLBENTO_SMOLVM")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", err_text(&out));
    let version = smolbento::smolvm::pin::pin().version.as_str();
    assert!(out_text(&out).contains(version), "{out:?}");
    let bin = Path::new(&smolvm_home())
        .join("engine")
        .join(version)
        .join("smolvm");
    assert!(bin.is_file(), "{} missing", bin.display());
}

pub(crate) fn reachable(e: &E2e, url: &str) -> bool {
    e.sbt(&[
        "exec",
        &e.name,
        "wget",
        "-q",
        "-T",
        "8",
        "-O",
        "/dev/null",
        url,
    ])
    .status
    .success()
}

/// Whether `url` gives any HTTP answer, an error status included, from `e`'s sandbox: the connection
/// was let through. `reachable` needs a 2xx, which a rate-limited API doesn't always give.
pub(crate) fn http_answers(e: &E2e, url: &str) -> bool {
    let out = e.sh(&e.name, &format!("wget -S -T 8 -O /dev/null {url} 2>&1"));
    let answered = out_text(&out).contains("HTTP/");
    if !answered {
        eprintln!("no HTTP answer from {url}: {out:?}");
    }
    answered
}

#[test]
#[ignore = "boots real VMs and reaches httpbin.org; run with `just e2e`"]
pub(crate) fn policy_changes_apply_on_start_and_live() {
    let e = E2e::new("pol");
    e.create_alpine_offline();
    e.ok(&["policy", "init", "deny-all"]);
    e.ok(&["stop", &e.name]); // allow-all -> restricted applies on the next start
    assert!(!reachable(&e, "https://httpbin.org"), "deny-all blocks");
    // A lookup alone could carry data out.
    let lookup = e.sh(&e.name, "nslookup httpbin.org");
    assert!(!lookup.status.success(), "deny-all blocks DNS: {lookup:?}");
    e.ok(&["policy", "allow", "network", "httpbin.org"]);
    assert!(reachable(&e, "https://httpbin.org"), "live allow");
    // The last host leaves a host-less list: closed live (no restart).
    e.ok(&["policy", "rm", "network", "--resource", "httpbin.org"]);
    assert!(!reachable(&e, "https://httpbin.org"), "live rm");
    assert!(
        !reachable(&e, "https://www.wikipedia.org"),
        "still restricted"
    );
    e.ok(&["policy", "init", "balanced"]);
    assert!(
        reachable(&e, "https://dl-cdn.alpinelinux.org/"),
        "balanced allows alpine"
    );
    assert!(
        !reachable(&e, "https://httpbin.org"),
        "balanced blocks httpbin.org"
    );
    let log = e.ok(&["policy", "log", &e.name]);
    assert!(log.contains("httpbin.org"), "{log}");
}

/// smolvm's allow list admits a host's address live, and closes it with the last host. smolvm-only:
/// the probe sends `Host: <ip>`, which a hosted sandbox's egress process judges by the rules, and
/// they allow httpbin.org by name only (sbx denies it too).
#[test]
#[ignore = "boots real VMs and reaches httpbin.org; run with `just e2e`"]
pub(crate) fn smolvm_allow_list_opens_and_closes_an_address_live() {
    let mut e = E2e::new("polip");
    e.vars.push(("SMOLBENTO_NETWORK_EGRESS", "smolvm".into()));
    e.ok(&["policy", "init", "deny-all"]);
    e.create_alpine_offline();
    e.ok(&["policy", "allow", "network", "httpbin.org"]);
    let ip = e.sh_ok(&e.name, HTTPBIN_IP);
    let ip = ip.trim();
    assert!(!ip.is_empty(), "httpbin.org resolved");
    let url = format!("http://{ip}/");
    assert!(http_answers(&e, &url), "live allow reaches {ip}");
    // The last host leaves a host-less list: closed live.
    e.ok(&["policy", "rm", "network", "--resource", "httpbin.org"]);
    assert!(
        !http_answers(&e, &url),
        "live rm closes {ip} (httpbin.org's address)"
    );
}

#[test]
#[ignore = "boots real VMs; run with `just e2e`"]
pub(crate) fn ports_publish_live() {
    let e = E2e::new("port");
    e.create_alpine_offline();
    smolvm_ok(&[
        "machine",
        "exec",
        "--name",
        &e.machine(),
        "-d",
        "--",
        "sh",
        "-c",
        "while true; do printf 'HTTP/1.0 200 OK\\r\\n\\r\\nhi-from-guest\\n' | nc -l -p 8000; done",
    ]);
    let port = smolbento::sandbox::options::free_port().unwrap();
    e.ok(&["ports", &e.name, "--publish", &format!("{port}:8000")]);
    // The guest's nc may not be listening yet: retry until it answers or the deadline passes.
    let mut body = Ok(String::new());
    wait_until(30, || {
        body = host_get(port, "/");
        body.as_ref().is_ok_and(|b| b.contains("hi-from-guest"))
    });
    let body = body.expect("published port answers");
    assert!(body.contains("hi-from-guest"), "{body}");
    e.ok(&["ports", &e.name, "--unpublish", &format!("{port}:8000")]);
}

/// A port published without a host port gets a new one at each start, as in sbx: here the old one
/// is taken while the sandbox is stopped, and the start still succeeds on a new one.
#[test]
#[ignore = "boots real VMs; run with `just e2e`"]
pub(crate) fn a_picked_port_is_picked_again_at_each_start() {
    let e = E2e::new("portre");
    e.create_alpine_offline();
    e.ok(&["ports", &e.name, "--publish", "8000"]);
    let host_port = || -> u16 {
        let rows: serde_json::Value =
            serde_json::from_str(&e.ok(&["ports", &e.name, "--json"])).unwrap();
        let row = rows
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["sandbox_port"] == 8000)
            .expect("8000 published");
        row["host_port"].as_u64().unwrap() as u16
    };
    let old = host_port();
    e.ok(&["stop", &e.name]);
    // Something else takes it while the sandbox is stopped.
    let _taken = std::net::TcpListener::bind(("127.0.0.1", old)).expect("old port free");
    e.ok(&["start", &e.name]);
    let new = host_port();
    assert_ne!(new, old);
    smolvm_ok(&[
        "machine",
        "exec",
        "--name",
        &e.machine(),
        "-d",
        "--",
        "sh",
        "-c",
        "while true; do printf 'HTTP/1.0 200 OK\\r\\n\\r\\nhi-again\\n' | nc -l -p 8000; done",
    ]);
    let mut body = Ok(String::new());
    wait_until(30, || {
        body = host_get(new, "/");
        body.as_ref().is_ok_and(|b| b.contains("hi-again"))
    });
    assert!(body.expect("new port answers").contains("hi-again"));
}

/// The pid of this sandbox's egress process, from the service manager; `None` while it isn't running.
pub(crate) fn egress_pid(unit: &std::path::Path) -> Option<u32> {
    let stem = unit.file_stem()?.to_str()?;
    let out = if cfg!(target_os = "macos") {
        let uid = smolbento::util::host_uid();
        let o = std::process::Command::new("launchctl")
            .args(["print", &format!("gui/{uid}/{stem}")])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&o.stdout).into_owned();
        let line = text
            .lines()
            .find(|l| l.trim_start().starts_with("pid = "))?;
        line.rsplit('=').next()?.trim().to_string()
    } else {
        let o = std::process::Command::new("systemctl")
            .args([
                "--user",
                "show",
                "-p",
                "MainPID",
                "--value",
                &format!("{stem}.service"),
            ])
            .output()
            .ok()?;
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };
    out.parse().ok().filter(|p| *p > 0)
}

#[test]
#[ignore = "boots real VMs and needs httpbin.org; run with `just e2e`"]
pub(crate) fn hosted_egress_swaps_a_credential() {
    let mut e = E2e::new("hegr");
    e.vars.push(("SMOLBENTO_NETWORK_EGRESS", "hosted".into()));
    e.own_httpbin_secret("TOK", BASIC_SECRET);
    e.create_alpine_offline();
    assert!(basic_auth_ok(&e, &e.name, "TOK", "real-secret-xyz"));
    let seen = e.sh_ok(&e.name, "printf %s \"$TOK\"");
    assert!(seen.starts_with("SMOL_PLACEHOLDER_"), "{seen}");
    assert!(!seen.contains("real-secret"), "{seen}");
    // A JSON body quoting the placeholder (an agent's history) is data: forwarded, not refused.
    e.sh_ok(
        &e.name,
        "wget -q -T 20 -O /dev/null --header 'Content-Type: application/json' \
         --post-data \"{\\\"said\\\":\\\"$TOK\\\"}\" https://httpbin.org/anything",
    );
    // So is a masked print of it (`gh auth status` style) in a header or the query.
    e.sh_ok(
        &e.name,
        "m=\"${TOK%_*}_****\"; wget -q -T 20 -O /dev/null --header \"X-Note: $m\" \
         \"https://httpbin.org/anything?note=$m\"",
    );
    assert!(
        basic_auth_ok(&e, &e.name, "TOK", "real-secret-xyz"),
        "still swaps after"
    );

    let unit = unit_files(&e, &e.name)
        .into_iter()
        .find(|u| u.to_string_lossy().contains("egress"))
        .expect("a hosted sandbox has an egress unit");
    // Socket activation restarts a killed egress process on the next connection.
    let pid = egress_pid(&unit).expect("the egress process runs after a request");
    let _ = std::process::Command::new("kill")
        .args(["-9", &pid.to_string()])
        .status();
    assert!(
        basic_auth_ok(&e, &e.name, "TOK", "real-secret-xyz"),
        "egress is restarted by its socket"
    );

    // A new value applies at once: `secret set` restarts the egress process.
    let out = e.own_httpbin_secret("TOK", "dXNlcjpyb3RhdGVkLXh5eg==");
    let now = format!("Applied to {} now", e.name);
    assert!(out.contains(&now), "{out}");
    assert!(basic_auth_ok(&e, &e.name, "TOK", "rotated-xyz"));
    assert!(!basic_auth_ok(&e, &e.name, "TOK", "real-secret-xyz"));
    // A removed one is gone at once.
    let out = e.ok(&["secret", "rm", "tok", "--sandbox", &e.name]);
    let gone = format!("Running sandboxes {} no longer send it", e.name);
    assert!(out.contains(&gone), "{out}");
    assert!(!basic_auth_ok(&e, &e.name, "TOK", "rotated-xyz"));

    e.ok(&["rm", "-f", &e.name]);
    assert!(unit_files(&e, &e.name).is_empty(), "units go with rm");
    assert!(!e.dir.path().join("data/egress").join(&e.name).exists());
}

#[test]
#[ignore = "boots real VMs and needs httpbin.org; run with `just e2e`"]
pub(crate) fn hosted_registry_login_fills_a_missing_authorization() {
    let mut e = E2e::new("hreg");
    e.vars.push(("SMOLBENTO_NETWORK_EGRESS", "hosted".into()));
    e.create_alpine_offline();
    let url = "https://httpbin.org/basic-auth/user/pass";
    let fetch = |header: &str| {
        e.sh(
            &e.name,
            &format!("wget -q -T 20 -O /dev/null {header} {url}"),
        )
        .status
        .success()
    };
    assert!(!fetch(""), "no login yet");

    // Stored after create: `secret set` restarts the running sandbox's egress process.
    let mut set = e
        .env(Command::new(env!("CARGO_BIN_EXE_smolbento")).args([
            "secret",
            "set",
            "--registry",
            "httpbin.org",
            "--username",
            "user",
            "--password-stdin",
            "--all-sandboxes",
        ]))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write as _;
    set.stdin.take().unwrap().write_all(b"pass").unwrap();
    let out = set.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", err_text(&out));

    assert!(fetch(""), "egress adds the login to a request without one");
    // user:wrong: the guest's own header goes upstream unchanged, so httpbin refuses it.
    assert!(
        !fetch("--header 'Authorization: Basic dXNlcjp3cm9uZw=='"),
        "egress keeps the guest's own header"
    );
    let env = e.sh_ok(&e.name, "env");
    assert!(!env.contains("dXNlcjpwYXNz"), "{env}");

    e.ok(&["secret", "rm", "--registry", "httpbin.org"]);
    assert!(!fetch(""), "a removed login is gone at once");
}

/// Without `--header`, a custom secret's placeholder is swapped only in the usual auth headers; in
/// any other the egress process refuses the request.
#[test]
#[ignore = "boots real VMs and needs httpbin.org; run with `just e2e`"]
pub(crate) fn hosted_custom_secret_header_limits_where_it_goes() {
    let mut e = E2e::new("hhdr");
    e.vars.push(("SMOLBENTO_NETWORK_EGRESS", "hosted".into()));
    let command = format!("printf {BASIC_SECRET}");
    e.ok(&[
        "secret",
        "set-custom",
        "--host",
        "httpbin.org",
        "--env",
        "TOK",
        "--command",
        &command,
        "--sandbox",
        &e.name,
    ]);
    e.create_alpine_offline();
    assert!(
        basic_auth_ok(&e, &e.name, "TOK", "real-secret-xyz"),
        "a default header"
    );
    let other = e.sh(
        &e.name,
        "wget -q -T 20 -O /dev/null --header \"X-Other: $TOK\" https://httpbin.org/headers",
    );
    assert!(
        !other.status.success(),
        "a header outside the defaults is refused"
    );
}

/// A running sandbox takes a command's new output once the old value is over its `--refresh`.
#[test]
#[ignore = "boots real VMs and needs httpbin.org; run with `just e2e`"]
pub(crate) fn hosted_command_secret_is_read_again() {
    let mut e = E2e::new("hfresh");
    e.vars.push(("SMOLBENTO_NETWORK_EGRESS", "hosted".into()));
    let value = e.dir.path().join("value");
    std::fs::write(&value, "dXNlcjp3cm9uZw==").unwrap();
    e.ok(&[
        "secret",
        "set-custom",
        "--host",
        "httpbin.org",
        "--env",
        "TOK",
        "--command",
        &format!("cat '{}'", value.display()),
        "--refresh",
        "1s",
        "--sandbox",
        &e.name,
    ]);
    e.create_alpine_offline();
    assert!(!basic_auth_ok(&e, &e.name, "TOK", "real-secret-xyz"));
    std::fs::write(&value, BASIC_SECRET).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert!(basic_auth_ok(&e, &e.name, "TOK", "real-secret-xyz"));
}

/// Sandbox `sb`'s egress log: a line per connection its egress process denied.
pub(crate) fn egress_log(e: &E2e, sb: &str) -> String {
    let log = e.dir.path().join("data/egress").join(sb).join("egress.log");
    std::fs::read_to_string(log).unwrap()
}

/// TLS to a secret's host must name it, but SSH names nothing and still gets there.
#[test]
#[ignore = "boots real VMs and reaches github.com; run with `just e2e`"]
pub(crate) fn hosted_ssh_reaches_a_secrets_host() {
    let mut e = E2e::new("hssh");
    e.vars.push(("SMOLBENTO_NETWORK_EGRESS", "hosted".into()));
    e.ok(&[
        "secret",
        "set-custom",
        "--host",
        "github.com",
        "--env",
        "TOK",
        "--command",
        "printf unused",
        "--sandbox",
        &e.name,
    ]);
    e.create_alpine_offline();
    // The egress process now knows the address as the secret's host's.
    assert!(http_answers(&e, "https://github.com"));
    // The client speaks first: the egress process waits for the guest's first bytes.
    let banner = e.sh(
        &e.name,
        "(printf 'SSH-2.0-test\\r\\n'; sleep 3) | nc -w 15 github.com 22 | head -c 8",
    );
    assert_eq!(String::from_utf8_lossy(&banner.stdout), "SSH-2.0-");
}

/// A hosted sandbox's egress process enforces a rule's port, which smolvm can't.
#[test]
#[ignore = "boots real VMs and reaches github.com; run with `just e2e`"]
pub(crate) fn hosted_port_rule() {
    let e = E2e::new("hport");
    e.ok(&["policy", "init", "deny-all"]);
    e.ok(&["policy", "allow", "network", "github.com:443"]);
    e.create_alpine_offline();
    assert!(reachable(&e, "https://github.com"), "port 443 is allowed");
    assert!(!reachable(&e, "http://github.com"), "port 80 isn't");
    let log = egress_log(&e, &e.name);
    assert!(log.contains("deny github.com:80: "), "{log}");
}

/// A name deny inside an allowed wildcard closes the connection once the guest sends its SNI.
#[test]
#[ignore = "boots real VMs and reaches github.com; run with `just e2e`"]
pub(crate) fn hosted_host_deny_inside_wildcard() {
    let e = E2e::new("hwild");
    e.ok(&["policy", "init", "deny-all"]);
    e.ok(&["policy", "allow", "network", "**.github.com"]);
    e.ok(&["policy", "deny", "network", "gist.github.com"]);
    e.create_alpine_offline();
    // Not api.github.com: CI runners sometimes resolve it to 127.0.0.2.
    let docs = http_answers(&e, "https://docs.github.com");
    assert!(docs, "the wildcard allows docs.github.com");
    assert!(
        !http_answers(&e, "https://gist.github.com"),
        "gist is denied"
    );
    let log = egress_log(&e, &e.name);
    assert!(log.contains("deny gist.github.com:443: "), "{log}");
}

/// An address deny with a port is decided before the guest sends anything: the egress process
/// answers smolvm's preamble with `ECONNREFUSED`, and the log line shows the deny came from it.
#[test]
#[ignore = "boots real VMs and reaches 1.1.1.1; run with `just e2e`"]
pub(crate) fn hosted_cidr_deny_is_a_refused_connect() {
    let e = E2e::new("hcidr");
    e.ok(&["policy", "deny", "network", "1.1.1.0/24:443"]);
    e.create_alpine_offline();
    // http_answers, not reachable: 1.1.1.1 redirects port 80 to 443.
    assert!(http_answers(&e, "http://1.1.1.1/"), "port 80 is allowed");
    assert!(!reachable(&e, "https://1.1.1.1"), "port 443 isn't");
    let log = egress_log(&e, &e.name);
    assert!(log.contains("deny 1.1.1.1:443: "), "{log}");
}

/// A `localhost:PORT` rule opens that host port alone to a hosted sandbox, where smolvm would open
/// every port.
#[test]
#[ignore = "boots real VMs; run with `just e2e`"]
pub(crate) fn hosted_localhost_port() {
    let (a, b) = (
        super::network::host_service(),
        super::network::host_service(),
    );
    let e = E2e::new("hlo");
    e.ok(&["policy", "init", "deny-all"]);
    e.ok(&["policy", "allow", "network", &format!("localhost:{a}")]);
    e.create_alpine_offline();
    let url = |p: u16| format!("http://host.docker.internal:{p}/");
    assert!(reachable(&e, &url(a)), "the rule's port");
    assert!(!reachable(&e, &url(b)), "another host port");
}

/// A deny applies to a running hosted sandbox from its next connection.
#[test]
#[ignore = "boots real VMs and reaches httpbin.org; run with `just e2e`"]
pub(crate) fn hosted_policy_change_is_live() {
    let e = E2e::new("hlive");
    e.create_alpine_offline();
    let boot = root_out(&e.name, "cat /proc/sys/kernel/random/boot_id");
    assert!(reachable(&e, "https://httpbin.org"), "allow-all");
    // Scoped: a global deny is refused while another test's sandbox binds an httpbin secret.
    e.ok(&[
        "policy",
        "deny",
        "network",
        "--sandbox",
        &e.name,
        "httpbin.org",
    ]);
    assert!(!reachable(&e, "https://httpbin.org"), "denied live");
    assert_eq!(
        root_out(&e.name, "cat /proc/sys/kernel/random/boot_id"),
        boot,
        "no restart"
    );
}

/// A fork of a hosted sandbox gets its own egress process: it swaps the parent's credential and
/// keeps the parent's deny.
#[test]
#[ignore = "boots real VMs and needs httpbin.org; run with `just e2e`"]
pub(crate) fn hosted_fork_swaps_and_enforces() {
    let e = E2e::new("hfork");
    e.git_repo();
    e.own_httpbin_secret("TOK", BASIC_SECRET);
    e.create_clone();
    let wiki = "https://www.wikipedia.org";
    assert!(reachable(&e, wiki), "allow-all");
    e.ok(&[
        "policy",
        "deny",
        "network",
        "--sandbox",
        &e.name,
        "www.wikipedia.org",
    ]);
    assert!(!reachable(&e, wiki), "the parent's deny");

    let forks = Machines(vec![format!("{}-fork-1", e.name)]);
    let f = &forks.0[0];
    assert_eq!(e.ok(&["fork", &e.name]).trim(), f.as_str());
    assert!(
        unit_files(&e, f)
            .iter()
            .any(|u| u.to_string_lossy().contains("egress")),
        "the fork has its own egress unit"
    );
    assert!(
        basic_auth_ok(&e, f, "TOK", "real-secret-xyz"),
        "the fork swaps"
    );
    let wget = format!("wget -q -T 8 -O /dev/null {wiki}");
    assert!(
        !e.sh(f, &wget).status.success(),
        "the deny holds in the fork"
    );
    e.ok(&["rm", "-f", f]);
    assert!(unit_files(&e, f).is_empty(), "the fork's units go with rm");
}

#[test]
#[ignore = "boots real VMs and needs httpbin.org; run with `just e2e`"]
pub(crate) fn secrets_are_placeholders_in_the_guest() {
    // smolvm's live credential binding: a hosted sandbox needs a recreate for a new service.
    let mut e = E2e::new("sec");
    e.vars.push(("SMOLBENTO_NETWORK_EGRESS", "smolvm".into()));
    e.ok(&["policy", "init", "balanced"]);
    e.own_httpbin_secret("TOK", BASIC_SECRET);
    e.create_alpine_offline();
    let seen = e.sh_ok(&e.name, "printf %s \"$TOK\"");
    assert!(seen.starts_with("SMOL_PLACEHOLDER_"), "{seen}");
    assert!(
        basic_auth_ok(&e, &e.name, "TOK", "real-secret-xyz"),
        "the host substitutes the secret"
    );
    assert!(
        !basic_auth_ok(&e, &e.name, "TOK", "other"),
        "httpbin checks the password"
    );
    // A new value reaches the running sandbox at once (smolvm's `machine credentials refresh`).
    let out = e.own_httpbin_secret("TOK", "dXNlcjpyb3RhdGVkLXh5eg==");
    let now = format!("Applied to {} now", e.name);
    assert!(out.contains(&now), "{out}");
    assert!(
        basic_auth_ok(&e, &e.name, "TOK", "rotated-xyz"),
        "the running sandbox uses the new value"
    );
    assert!(!basic_auth_ok(&e, &e.name, "TOK", "real-secret-xyz"));
    // A service it was created without is bound at once (`machine credentials add`).
    let out = e.own_httpbin_secret("TOK2", "dXNlcjpzZWNvbmQteHl6");
    assert!(out.contains(&now), "{out}");
    assert!(basic_auth_ok(&e, &e.name, "TOK2", "second-xyz"));
    // A removed one stops being sent at once.
    let out = e.ok(&["secret", "rm", "tok", "--sandbox", &e.name]);
    let gone = format!("Running sandboxes {} no longer send it", e.name);
    assert!(out.contains(&gone), "{out}");
    assert!(
        !basic_auth_ok(&e, &e.name, "TOK", "rotated-xyz"),
        "the removed value isn't sent"
    );
}

/// A sandbox that booted with no secrets records one set later, and uses it from its next start.
#[test]
#[ignore = "boots real VMs and needs httpbin.org; run with `just e2e`"]
pub(crate) fn a_secret_set_after_create_is_bound_without_recreating() {
    // smolvm binds it at the next start (a hosted sandbox binds it live: see below).
    let mut e = E2e::new("secadd");
    e.vars.push(("SMOLBENTO_NETWORK_EGRESS", "smolvm".into()));
    e.ok(&["policy", "init", "balanced"]);
    e.create_alpine_offline();
    // Running, but booted with no bindings: smolvm takes the new one from its next start.
    let out = e.own_httpbin_secret("TOK", BASIC_SECRET);
    let next = format!("Applies to {} on their next start", e.name);
    assert!(out.contains(&next), "{out}");
    e.ok(&["stop", &e.name]);
    assert!(
        basic_auth_ok(&e, &e.name, "TOK", "real-secret-xyz"),
        "bound from its next start"
    );
}

/// A running hosted sandbox binds a secret set after create at once: its egress process restarts
/// with the binding, and a new command sees the placeholder.
#[test]
#[ignore = "boots real VMs and needs httpbin.org; run with `just e2e`"]
pub(crate) fn a_secret_set_after_create_binds_a_hosted_sandbox_live() {
    let mut e = E2e::new("secaddh");
    e.vars.push(("SMOLBENTO_NETWORK_EGRESS", "hosted".into()));
    e.ok(&["policy", "init", "balanced"]);
    e.create_alpine_offline();
    let out = e.own_httpbin_secret("TOK", BASIC_SECRET);
    let now = format!("Applied to {} now", e.name);
    assert!(out.contains(&now), "{out}");
    assert!(
        basic_auth_ok(&e, &e.name, "TOK", "real-secret-xyz"),
        "bound live, without a restart"
    );
}

/// A create whose first start fails removes the sandbox, and the remote `--clone` added with it:
/// this Alpine has no git, so the clone inside the VM fails.
#[test]
#[ignore = "boots real VMs; run with `just e2e`"]
pub(crate) fn a_failed_clone_create_removes_the_sandbox() {
    let e = E2e::new("clonefail");
    let remote = format!("sandbox-{}", e.name);
    e.git_repo();

    let archive = Image::alpine_agent_archive();
    let head = ["--clone", "-t", archive.to_str().unwrap(), "shell"];
    let out = e.try_create(&e.name, &head);
    let err = err_text(&out);
    assert!(!out.status.success(), "{err}");
    // smolvm 1.39 prefixes the shell's message with `line 0: `.
    assert!(
        err.contains("in the sandbox: sh: ") && err.contains("git: not found"),
        "{err}"
    );
    assert!(err.contains("the sandbox was removed"), "{err}");
    assert!(!e.ok(&["ls", "-q"]).lines().any(|n| n == e.name), "removed");
    assert!(
        !e.git_ok(&["remote"]).lines().any(|r| r == remote),
        "remote dropped with the sandbox"
    );
}

#[test]
#[ignore = "boots real VMs; run with `just e2e`"]
pub(crate) fn clone_round_trip() {
    let e = E2e::new("clone");
    let ws = e.workspace();
    let ws = ws.to_str().unwrap();
    let remote = format!("sandbox-{}", e.name);
    e.git_repo();
    e.git_ok(&[
        "remote",
        "add",
        "origin",
        "https://u:tok@example.com/o/r.git",
    ]);
    e.ok(&[
        "secret",
        "set-custom",
        "--host",
        "example.com",
        "--env",
        "TOK",
        "--command",
        "printf real-secret-xyz",
    ]);

    e.create_clone();
    assert!(
        e.git_ok(&["remote"]).lines().any(|r| r == remote),
        "remote added"
    );

    let url = e.ok(&[
        "exec", &e.name, "git", "-C", ws, "remote", "get-url", "origin",
    ]);
    assert_eq!(
        url.trim(),
        "https://example.com/o/r.git",
        "userinfo stripped"
    );
    let tok = e.sh_ok(&e.name, "printf %s \"$TOK\"");
    assert!(tok.starts_with("SMOL_PLACEHOLDER_"), "{tok}");
    e.guest_commit(&e.name, "guest-one");
    e.ok(&["exec", &e.name, "git", "-C", ws, "tag", "v9.9.9"]);
    assert_eq!(
        std::fs::read_to_string(e.workspace().join("README")).unwrap(),
        "host\n",
        "the host checkout is untouched"
    );
    e.git_ok(&["fetch", "-q", &remote]);
    let log = e.git_ok(&["log", "--format=%s", &format!("{remote}/main")]);
    assert_eq!(log, "guest-one\nhost commit\n");
    assert_eq!(
        e.git_ok(&["tag", "-l"]),
        "",
        "the agent's tags stay in the sandbox"
    );

    let touch = e.sbt(&["exec", &e.name, "touch", "/run/sandbox/source/x"]);
    assert!(!touch.status.success(), "/run/sandbox/source is read-only");
    // Known, as in sbx: the host repo's config, credentials included, is readable in the sandbox.
    let config = e.ok(&["exec", &e.name, "cat", "/run/sandbox/source/config"]);
    assert!(config.contains("u:tok@example.com"), "{config}");

    // Fetching a stopped sandbox starts it, fetches and stops it again; the clone survives.
    e.guest_commit(&e.name, "guest-two");
    e.ok(&["stop", &e.name]);
    e.git_ok(&["fetch", "-q", &remote]);
    assert_eq!(e.state(), "stopped");
    let log = e.git_ok(&["log", "--format=%s", "-1", &format!("{remote}/main")]);
    assert_eq!(log, "guest-two\n");

    e.ok(&["rm", "-f", &e.name]);
    assert!(
        !e.git_ok(&["remote"]).lines().any(|r| r == remote),
        "rm removes the remote"
    );
}

#[test]
#[ignore = "boots real VMs; run with `just e2e`"]
pub(crate) fn an_extra_workspace_mounts_at_its_target() {
    let e = E2e::new("wstarget");
    let data = e.dir.path().join("extra");
    std::fs::create_dir(&data).unwrap();
    std::fs::write(data.join("d.txt"), "from-host").unwrap();
    let archive = Image::alpine_agent_archive();
    let ws = e.workspace().display().to_string();
    let extra = format!("{}:/opt/data:ro", data.display());
    e.ok(&[
        "create",
        "-t",
        archive.to_str().unwrap(),
        "shell",
        &ws,
        &extra,
        "--name",
        &e.name,
        "--cpus",
        "1",
        "-m",
        "1g",
    ]);
    assert!(
        e.sh_ok(&e.name, "cat /opt/data/d.txt")
            .contains("from-host")
    );
    assert!(!e.sh(&e.name, "touch /opt/data/x").status.success());
}

/// `bento mount` reaches a running sandbox and lasts across a restart; `umount` takes the folder
/// away at once, and for good.
#[test]
#[ignore = "boots real VMs; run with `just e2e`"]
pub(crate) fn a_mount_is_live_and_survives_a_restart() {
    let e = E2e::new("mount");
    let archive = Image::alpine_agent_archive();
    let ws = e.workspace().display().to_string();
    let dir = |name: &str| {
        let d = e.dir.path().join(name);
        std::fs::create_dir(&d).unwrap();
        std::fs::write(d.join("f"), name).unwrap();
        d.display().to_string()
    };
    let (rw, ro) = (
        format!("{}:/opt/rw", dir("rw")),
        format!("{}:/opt/ro:ro", dir("ro")),
    );
    let image = archive.to_str().unwrap();
    e.ok(&[
        "create", "-t", image, "shell", &ws, "--name", &e.name, "--cpus", "1", "-m", "1g",
    ]);
    e.ok(&["mount", &e.name, &rw]);
    e.ok(&["mount", &e.name, &ro]);
    for again in [false, true] {
        if again {
            e.ok(&["stop", &e.name]);
            e.ok(&["start", &e.name]);
        }
        assert_eq!(e.sh_ok(&e.name, "cat /opt/ro/f").trim(), "ro", "{again}");
        e.sh_ok(&e.name, "echo x >/opt/rw/new && rm /opt/rw/new");
        assert!(!e.sh(&e.name, "touch /opt/ro/x").status.success());
    }
    e.ok(&["umount", &e.name, &rw]);
    assert!(!e.sh(&e.name, "cat /opt/rw/f").status.success());
    e.ok(&["stop", &e.name]);
    e.ok(&["umount", &e.name, ro.trim_end_matches(":ro")]);
    e.ok(&["start", &e.name]);
    assert!(
        !e.sh(&e.name, "cat /opt/ro/f || cat /opt/rw/f")
            .status
            .success()
    );
}

#[test]
#[ignore = "boots real VMs; run with `just e2e`"]
pub(crate) fn a_clone_sandbox_clones_every_repo() {
    let e = E2e::new("clones");
    let b = format!("{}-b", e.name);
    let _b = Machines(vec![b.clone()]);
    let ws = e.workspace();
    let web = e.dir.path().join("web");
    std::fs::create_dir(&web).unwrap();
    // The sandbox sees the real path (macOS's temp dir is under a symlink).
    let web = web.canonicalize().unwrap();
    e.git_repo();
    let w = web.to_str().unwrap();
    std::fs::write(web.join("README"), "host\n").unwrap();
    e.git_ok(&["-C", w, "init", "-q", "-b", "main"]);
    e.git_ok(&["-C", w, "add", "README"]);
    e.git_ok(&["-C", w, "commit", "-q", "-m", "web host commit"]);
    let archive = Image::git_agent_archive();
    let create = |name: &str| {
        e.ok(&[
            "create",
            "--clone",
            "-t",
            archive.to_str().unwrap(),
            "shell",
            ws.to_str().unwrap(),
            w,
            "--name",
            name,
            "--cpus",
            "1",
            "-m",
            "1g",
        ]);
    };
    create(&e.name);
    let remote = format!("sandbox-{}", e.name);
    let commit = |sb: &str, dir: &str, msg: &str| {
        e.sh_ok(
            sb,
            &format!(
                "cd {dir} && echo {msg} >> README && git -c user.name=a -c user.email=a@a \
                 -c commit.gpgsign=false commit -q -am {msg}"
            ),
        );
    };
    commit(&e.name, ws.to_str().unwrap(), "ws-guest");
    commit(&e.name, w, "web-guest");
    assert_eq!(
        std::fs::read_to_string(web.join("README")).unwrap(),
        "host\n",
        "the second repo's host checkout is untouched: it's a clone, not a mount"
    );
    for (dir, want) in [(ws.to_str().unwrap(), "ws-guest"), (w, "web-guest")] {
        e.git_ok(&["-C", dir, "fetch", "-q", &remote]);
        let log = e.git_ok(&[
            "-C",
            dir,
            "log",
            "--format=%s",
            "-1",
            &format!("{remote}/main"),
        ]);
        assert_eq!(log.trim(), want, "{dir}");
    }

    // A second sandbox on the same repos has its own copies.
    create(&b);
    let log = e.sh_ok(&b, &format!("git -C {w} log --format=%s -1"));
    assert_eq!(log.trim(), "web host commit");
}

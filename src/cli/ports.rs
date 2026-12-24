//! `bento ports`: publish ports on a sandbox (smolvm applies TCP changes live, and UDP ones only
//! while it's stopped).

use anyhow::{Result, bail};
use std::io::Write;

use super::{Ctx, PortCmd, PortsArgs, table};
use crate::provision;
use crate::sandbox::{self, labels, options};
use crate::smolvm::{PortMap, PublishedPort, Runner};

/// sbx 0.55's `port ls|publish|unpublish` as the `ports` flags they replace.
pub fn from_port(cmd: PortCmd) -> PortsArgs {
    let (sandbox, publish, unpublish, output) = match cmd {
        PortCmd::Ls { sandbox, output } => (sandbox, vec![], vec![], output),
        PortCmd::Publish {
            sandbox,
            specs,
            output,
        } => (sandbox, specs, vec![], output),
        PortCmd::Unpublish {
            sandbox,
            specs,
            output,
        } => (sandbox, vec![], specs, output),
    };
    PortsArgs {
        sandbox,
        publish,
        unpublish,
        output,
    }
}

pub fn run<R: Runner>(ctx: &mut Ctx<R>, a: &PortsArgs) -> Result<i32> {
    let mut sb = sandbox::get(&ctx.vm, &a.sandbox)?;
    if a.publish.is_empty() && a.unpublish.is_empty() {
        write!(&ctx.out, "{}", list(&sb.ports, &a.output)?)?;
        return Ok(0);
    }
    // One change at a time: smolvm keeps only one of two made at once, and so would our label.
    let _lock = crate::config::lock(&ctx.paths.cache.join("ports").join(sb.name()))?;
    sb = sandbox::get(&ctx.vm, &a.sandbox)?;
    let publish = a
        .publish
        .iter()
        .map(|p| options::parse_publish(p, &options::free_port))
        .collect::<Result<Vec<PortMap>>>()?;
    let unpublish = (a.unpublish.iter())
        .map(|p| unpublished(&sb, p))
        .collect::<Result<Vec<Vec<PortMap>>>>()?
        .concat();
    let udp = publish.iter().chain(&unpublish).any(|p| p.udp);
    if udp && sb.is_running() {
        bail!(
            "smolvm can't change UDP ports on a running sandbox; `bento stop {}` first, or publish it when creating",
            sb.name()
        );
    }
    if !publish.is_empty() && !udp {
        // sbx starts a stopped sandbox to publish on it; UDP ports can only change while stopped.
        let was_stopped = !sb.is_running();
        provision::ensure_running(ctx, &mut sb)?;
        if was_stopped {
            // Its start picked new host ports: their label is the current one.
            sb = sandbox::get(&ctx.vm, &a.sandbox)?;
        }
    }
    // Not its own: publishing one again is fine, and it can change to another sandbox port.
    let own = |p: &&PortMap| sb.ports.iter().any(|q| q.host == p.host);
    provision::check_ports_free(ctx, publish.iter().filter(|p| !own(p)).copied())?;
    // The picked ones are picked again at each start, as sbx: recorded until unpublished.
    let gone: Vec<String> = unpublish.iter().map(PortMap::arg).collect();
    let mut auto: Vec<String> = (sb.meta.rec.auto_ports.iter())
        .filter(|p| !gone.contains(p))
        .cloned()
        .collect();
    auto.extend(
        (a.publish.iter().zip(&publish))
            .filter(|(spec, _)| options::picks_host(spec))
            .map(|(_, p)| p.arg()),
    );
    ctx.vm.update(&sb.machine, &unpublish, &publish, &[])?;
    // Its own update: the machine may be running (see `Smolvm::update`).
    if auto != sb.meta.rec.auto_ports {
        ctx.vm
            .set_label(&sb.machine, labels::AUTO_PORTS, &auto.join(","))?;
    }
    if a.output.is_table() {
        for p in &publish {
            writeln!(&ctx.out, "Published 127.0.0.1:{} -> {}", p.host, p.guest)?;
        }
        for p in &unpublish {
            writeln!(&ctx.out, "Unpublished 127.0.0.1:{}", p.host)?;
        }
    } else {
        // The ports this call published, as the listing shows them.
        let published: Vec<PublishedPort> = publish
            .iter()
            .filter(|p| !p.udp)
            .map(|p| PublishedPort {
                host: p.host,
                guest: p.guest,
            })
            .collect();
        write!(&ctx.out, "{}", list(&published, &a.output)?)?;
    }
    Ok(0)
}

/// What unpublishing SPEC removes: `HOST:PORT[/proto]`, or a bare TCP `PORT` on every host port
/// it's published on (as sbx's `port unpublish`).
fn unpublished(sb: &sandbox::Sandbox, spec: &str) -> Result<Vec<PortMap>> {
    let no_free = || -> Result<u16> { bail!("unpublish needs HOST:PORT, or a TCP PORT") };
    if let Ok(guest) = spec.parse::<u16>() {
        let maps: Vec<PortMap> = (sb.ports.iter())
            .filter(|p| p.guest == guest)
            .map(|p| options::parse_publish(&format!("{}:{guest}", p.host), &no_free))
            .collect::<Result<_>>()?;
        if maps.is_empty() {
            bail!("sandbox port {guest} isn't published on {}", sb.name());
        }
        return Ok(maps);
    }
    let map = options::parse_publish(spec, &no_free)?;
    // smolvm says nothing about a port that isn't published. It lists only the TCP ones, and none
    // of a stopped machine.
    let published = |p: &PublishedPort| p.host == map.host && p.guest == map.guest;
    if sb.is_running() && !map.udp && !sb.ports.iter().any(published) {
        bail!(
            "127.0.0.1:{} -> {} isn't published on {name}\n  try: bento ports {name}",
            map.host,
            map.guest,
            name = sb.name()
        );
    }
    Ok(vec![map])
}

/// The published ports: sbx's JSON/YAML rows, or the table.
fn list(ports: &[PublishedPort], output: &super::OutputArgs) -> Result<String> {
    /// In sbx's key order.
    #[derive(serde::Serialize)]
    struct Row {
        host_ip: &'static str,
        host_port: u16,
        sandbox_port: u16,
        protocol: &'static str,
    }
    let rows: Vec<Row> = ports
        .iter()
        .map(|p| Row {
            host_ip: "127.0.0.1",
            host_port: p.host,
            sandbox_port: p.guest,
            protocol: "tcp",
        })
        .collect();
    Ok(output
        .structured(&rows)?
        .unwrap_or_else(|| render_list(ports)))
}

fn render_list(ports: &[PublishedPort]) -> String {
    if ports.is_empty() {
        return "No published ports\n".into();
    }
    let mut lines = Vec::new();
    for p in ports {
        lines.push(vec![format!("127.0.0.1:{}", p.host), p.guest.to_string()]);
    }
    table(&["HOST", "SANDBOX PORT"], lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::*;

    fn sandbox(t: &TestEnv, state: &str) {
        t.sandbox("a1", state, &[]);
    }

    /// Running `a1` with these (host, sandbox) ports published.
    fn publishing(t: &TestEnv, labels: &[(&str, &str)], ports: &[(u16, u16)]) {
        let setup = crate::host_service::namespace(&t.ctx.paths);
        let mut all = vec![("sbx.setup", setup.as_str())];
        all.extend_from_slice(labels);
        let mut m: serde_json::Value =
            serde_json::from_str(&sandbox_json("a1", "running", &all)).unwrap();
        m["published_ports"] = (ports.iter())
            .map(|(h, g)| serde_json::json!({"host": h, "guest": g}))
            .collect();
        t.runner().ok(&["machine", "status"], &m.to_string());
    }

    #[test]
    fn list_as_json_has_sbxs_keys() {
        let ports = [PublishedPort {
            host: 18999,
            guest: 8999,
        }];
        let json = super::super::OutputArgs {
            json: true,
            ..Default::default()
        };
        let v: serde_json::Value = serde_json::from_str(&list(&ports, &json).unwrap()).unwrap();
        assert_eq!(
            v,
            serde_json::json!([{"host_ip": "127.0.0.1", "host_port": 18999, "sandbox_port": 8999, "protocol": "tcp"}])
        );
        // Without a format it's the table.
        let table = list(&ports, &Default::default()).unwrap();
        assert!(table.starts_with("HOST"), "{table}");
    }

    /// smolvm takes over a port that a program on the Mac listens on for every address.
    #[test]
    fn a_host_port_in_use_is_refused_unless_its_the_sandboxs_own() {
        let mut t = test_env(&[]);
        t.ctx.port_in_use = |p| p == 8080;
        publishing(&t, &[], &[(8080, 80)]);
        t.sbt(&["port", "publish", "a1", "8080:80"]).unwrap();
        publishing(&t, &[], &[]);
        for cmd in [
            &["port", "publish", "a1", "8080:80"][..],
            &["create", "shell", ".", "--name", "b1", "-p", "8080:80"],
        ] {
            if cmd[0] == "create" {
                t.runner()
                    .fail(&["machine", "status"], "NOT_FOUND", "vm not found");
            }
            let err = t.sbt_err(cmd);
            assert!(err.contains("8080 is already in use"), "{cmd:?}: {err}");
        }
        let updates = t.calls().into_iter().filter(|l| l.contains("8080:80"));
        assert_eq!(updates.count(), 1, "{:?}", t.calls());
    }

    #[test]
    fn publish_with_json_prints_the_published_ports_not_text() {
        let mut t = test_env(&[]);
        sandbox(&t, "running");
        t.sbt(&["ports", "a1", "--publish", "8080:80", "--json"])
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&t.stdout()).unwrap();
        assert_eq!(
            v,
            serde_json::json!([{"host_ip": "127.0.0.1", "host_port": 8080, "sandbox_port": 80, "protocol": "tcp"}])
        );
        publishing(&t, &[], &[(8080, 80)]);
        t.sbt(&["ports", "a1", "--unpublish", "8080:80", "--json"])
            .unwrap();
        assert_eq!(t.stdout(), "[]\n");
    }

    #[test]
    fn port_group_publishes_unpublishes_and_lists() {
        let mut t = test_env(&[]);
        sandbox(&t, "running");
        t.sbt(&["port", "publish", "a1", "8080:80", "--json"])
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&t.stdout()).unwrap();
        assert_eq!(v[0]["host_port"], 8080);
        publishing(&t, &[], &[(8080, 80), (9090, 90)]);
        t.sbt(&["port", "unpublish", "a1", "8080:80", "9090:90"])
            .unwrap();
        assert_eq!(
            t.calls().last().unwrap(),
            "machine update -n sbx-a1 --remove-port 8080:80 --remove-port 9090:90"
        );
        t.stdout();
        t.sbt(&["port", "ls", "a1"]).unwrap();
        let ls = t.stdout();
        t.sbt(&["ports", "a1"]).unwrap();
        assert_eq!(ls, t.stdout(), "the same listing as `ports`");
    }

    /// `port unpublish SANDBOX 80` takes sandbox port 80 off every host port it's published on.
    #[test]
    fn unpublish_a_bare_port_takes_it_from_every_host_port() {
        let mut t = test_env(&[]);
        publishing(&t, &[], &[(8080, 80), (9090, 80), (7000, 81)]);
        t.sbt(&["port", "unpublish", "a1", "80"]).unwrap();
        assert_eq!(
            t.calls().last().unwrap(),
            "machine update -n sbx-a1 --remove-port 8080:80 --remove-port 9090:80"
        );
        let err = t.sbt_err(&["port", "unpublish", "a1", "82"]);
        assert!(err.contains("82"), "{err}");
        // Nor with the wrong host port.
        let err = t.sbt_err(&["port", "unpublish", "a1", "8081:80"]);
        assert!(err.contains("8081 -> 80 isn't published on a1"), "{err}");
    }

    #[test]
    fn publish_starts_a_stopped_sandbox_then_updates() {
        let mut t = test_env(&[]);
        sandbox(&t, "stopped");
        t.sbt(&["ports", "a1", "--publish", "8080:80"]).unwrap();
        let lines = t.calls();
        assert!(lines.contains(&"machine start -n sbx-a1 --branchable".to_string()));
        assert_eq!(lines.last().unwrap(), "machine update -n sbx-a1 -p 8080:80");
    }

    #[test]
    fn unpublish_and_udp_rules() {
        let mut t = test_env(&[]);
        publishing(&t, &[], &[(8080, 80)]);
        t.sbt(&["ports", "a1", "--unpublish", "8080:80"]).unwrap();
        assert_eq!(
            t.calls().last().unwrap(),
            "machine update -n sbx-a1 --remove-port 8080:80"
        );
        assert!(
            t.sbt_err(&["ports", "a1", "--unpublish", "80/udp"])
                .contains("HOST:PORT")
        );
        let err = t.sbt_err(&["ports", "a1", "--publish", "5353:53/udp"]);
        assert!(err.contains("stop"), "{err}");
    }

    /// A port published without a host port is picked again at each start (as sbx): recorded on
    /// publish, forgotten on unpublish.
    #[test]
    fn a_picked_port_is_recorded_until_unpublished() {
        let mut t = test_env(&[]);
        publishing(&t, &[("sbx.auto-ports", "40001:80")], &[(40001, 80)]);
        t.sbt(&["ports", "a1", "--publish", "81"]).unwrap();
        // Two updates: smolvm refuses ports and labels together on a running machine.
        let calls = t.calls();
        let [publish, label] = &calls[calls.len() - 2..] else {
            unreachable!()
        };
        let port = publish
            .strip_prefix("machine update -n sbx-a1 -p ")
            .unwrap_or_else(|| panic!("{publish}"));
        let picked = label
            .strip_prefix("machine update -n sbx-a1 --label sbx.auto-ports=40001:80,")
            .unwrap_or_else(|| panic!("{label}"));
        assert!(picked.ends_with(":81") && port == picked, "{calls:?}");
        t.sbt(&["ports", "a1", "--unpublish", "40001:80"]).unwrap();
        let calls = t.calls();
        assert_eq!(
            calls[calls.len() - 2..],
            [
                "machine update -n sbx-a1 --remove-port 40001:80",
                "machine update -n sbx-a1 --label sbx.auto-ports=",
            ]
        );
    }

    /// Publishing on a stopped sandbox starts it, which picks new host ports: the label keeps
    /// those, not the ones from before the start.
    #[test]
    fn publishing_on_a_stopped_sandbox_keeps_the_ports_its_start_picked() {
        let mut t = test_env(&[]);
        // After the start: what its re-pick recorded.
        t.sandbox("a1", "running", &[("sbx.auto-ports", "45000:80")]);
        t.runner().once_ok(
            &["machine", "status"],
            &crate::testutil::sandbox_json("a1", "stopped", &[("sbx.auto-ports", "40001:80")]),
        );
        t.sbt(&["ports", "a1", "--publish", "81"]).unwrap();
        let label = t.calls().last().unwrap().clone();
        assert!(
            label.starts_with("machine update -n sbx-a1 --label sbx.auto-ports=45000:80,"),
            "{label}"
        );
    }

    #[test]
    fn udp_ports_change_on_a_stopped_sandbox_without_starting_it() {
        let mut t = test_env(&[]);
        sandbox(&t, "stopped");
        t.sbt(&[
            "ports",
            "a1",
            "--publish",
            "5353:53/udp",
            "--publish",
            "8080:80",
        ])
        .unwrap();
        t.sbt(&["ports", "a1", "--unpublish", "5353:53/udp"])
            .unwrap();
        let lines = t.calls();
        assert!(!t.made("machine start"), "{lines:?}");
        let updates: Vec<&String> = lines.iter().filter(|l| l.contains("update")).collect();
        assert_eq!(
            updates,
            [
                "machine update -n sbx-a1 -p 5353:53/udp -p 8080:80",
                "machine update -n sbx-a1 --remove-port 5353:53/udp"
            ]
        );
        // A stopped sandbox lists no ports, so one can't be told from a typo.
        t.sbt(&["ports", "a1", "--unpublish", "8080:80"]).unwrap();
        assert_eq!(
            t.calls().last().unwrap(),
            "machine update -n sbx-a1 --remove-port 8080:80"
        );
    }

    #[test]
    fn list_without_flags() {
        let mut t = test_env(&[]);
        sandbox(&t, "running");
        assert_eq!(t.sbt(&["ports", "a1"]).unwrap(), 0);
        assert!(!t.calls().iter().any(|l| l.contains("update")));
    }

    #[test]
    fn list_output() {
        assert_eq!(render_list(&[]), "No published ports\n");
        let listed = render_list(&[PublishedPort {
            host: 8080,
            guest: 80,
        }]);
        let mut rows = listed
            .lines()
            .map(|l| l.split_whitespace().collect::<Vec<_>>());
        assert_eq!(rows.next().unwrap(), ["HOST", "SANDBOX", "PORT"]);
        assert_eq!(rows.next().unwrap(), ["127.0.0.1:8080", "80"]);
    }
}

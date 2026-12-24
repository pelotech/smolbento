//! Parsing sbx's create-time options: ports, memory, CPUs and environment.

use std::collections::BTreeMap;
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};

use crate::smolvm::PortMap;

/// Parses sbx's `[[IP:]HOST:]PORT[/proto]`. A missing host port gets a free one.
pub fn parse_publish(spec: &str, free_port: &dyn Fn() -> Result<u16>) -> Result<PortMap> {
    let (body, udp) = match spec.rsplit_once('/') {
        Some((b, "tcp")) => (b, false),
        Some((b, "udp")) => (b, true),
        Some((_, p)) => bail!("unknown protocol '{p}' in '{spec}' (use tcp or udp)"),
        None => (spec, false),
    };
    let parts: Vec<&str> = body.split(':').collect();
    let (ip, host, guest) = match parts.as_slice() {
        [g] => (None, None, *g),
        [h, g] => (None, Some(*h), *g),
        [ip, h, g] => (Some(*ip), Some(*h), *g),
        _ => bail!("invalid port '{spec}'; expected [[IP:]HOST:]PORT[/proto]"),
    };
    if let Some(ip) = ip
        && ip != "127.0.0.1"
        && ip != "localhost"
    {
        bail!("can't bind {ip}: smolbento publishes on 127.0.0.1 and ::1 only");
    }
    let guest = parse_port(guest, spec)?;
    let host = match host {
        Some(h) if !h.is_empty() => parse_port(h, spec)?,
        _ => free_port()?,
    };
    Ok(PortMap { host, guest, udp })
}

fn parse_port(value: &str, spec: &str) -> Result<u16> {
    match value.parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => bail!("invalid port '{value}' in '{spec}'"),
    }
}

pub fn free_port() -> Result<u16> {
    Ok(free_ports(1)?[0])
}

/// `n` free ports, all different: each is held until every one is picked.
pub fn free_ports(n: usize) -> Result<Vec<u16>> {
    let held = (0..n)
        .map(|_| TcpListener::bind(("127.0.0.1", 0)).context("finding a free port"))
        .collect::<Result<Vec<_>>>()?;
    held.iter().map(|l| Ok(l.local_addr()?.port())).collect()
}

/// Whether `spec` (`-p`) leaves the host port to be picked: then a start picks a new one, as sbx.
pub fn picks_host(spec: &str) -> bool {
    parse_publish(spec, &|| Ok(0)).is_ok_and(|p| p.host == 0)
}

/// Parses `4g`, `512m`, `512MiB` or a byte count into MiB (minimum 512).
pub fn parse_memory(value: &str) -> Result<u64> {
    let mib = crate::util::parse_size(value, "memory")? >> 20;
    if mib < 512 {
        bail!("memory must be at least 512MiB, got '{value}'");
    }
    Ok(mib)
}

/// sbx's default: half of host memory, clamped to 512 MiB–32 GiB.
pub fn default_memory_mib(host_mib: u64) -> u64 {
    (host_mib / 2).clamp(512, 32768)
}

pub fn host_memory_mib() -> Result<u64> {
    #[cfg(unix)]
    {
        // SAFETY: sysconf reads system values and has no preconditions.
        let (pages, size) = unsafe {
            (
                libc::sysconf(libc::_SC_PHYS_PAGES),
                libc::sysconf(libc::_SC_PAGESIZE),
            )
        };
        if pages <= 0 || size <= 0 {
            bail!("reading host memory: sysconf failed");
        }
        Ok((pages as u64 * size as u64) >> 20)
    }
    #[cfg(not(unix))]
    {
        bail!("reading host memory is not supported on this platform")
    }
}

/// The most CPUs smolvm gives a machine. It takes a higher number, but then can't fork it.
const MAX_CPUS: u32 = 16;

/// sbx's `--cpus 0` means all host CPUs.
pub fn host_cpus() -> u32 {
    let n = std::thread::available_parallelism().map_or(1, |n| n.get() as u32);
    n.min(MAX_CPUS)
}

/// The CPUs asked for, or the most a sandbox can have.
pub fn cap_cpus(asked: u32) -> u32 {
    if asked > MAX_CPUS {
        crate::warning!("a sandbox can have at most {MAX_CPUS} CPUs, not {asked}");
    }
    asked.min(MAX_CPUS)
}

/// `--env-file` lines, then `-e` items. `KEY=VALUE` is taken as is; a bare `KEY` copies the
/// host's value and is skipped when the host doesn't have it. A line that is neither (no name,
/// or a name with spaces) is an error, named by its file and line. The runtime-owned names are
/// dropped with a warning (`env::drop_runtime_owned`).
pub fn parse_env(
    items: &[String],
    files: &[PathBuf],
    host: &BTreeMap<String, String>,
) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut add = |item: &str, origin: &dyn Fn() -> String| -> Result<()> {
        let (key, value) = match item.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (item, None),
        };
        if key.is_empty() || key.contains(char::is_whitespace) {
            bail!("{}: expected KEY=VALUE or KEY", origin());
        }
        match value {
            Some(v) => out.push((key.to_string(), v.to_string())),
            None => out.extend(host.get(key).map(|v| (key.to_string(), v.clone()))),
        }
        Ok(())
    };
    for file in files {
        let text =
            fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
        for (n, line) in text.lines().map(str::trim).enumerate() {
            if !line.is_empty() && !line.starts_with('#') {
                add(line, &|| format!("{}:{}", file.display(), n + 1))?;
            }
        }
    }
    for item in items {
        add(item, &|| format!("--env '{item}'"))?;
    }
    super::env::drop_runtime_owned(&mut out);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed() -> Result<u16> {
        Ok(40000)
    }

    #[test]
    fn a_sandbox_never_gets_more_cpus_than_smolvm_can_fork() {
        assert_eq!([cap_cpus(2), cap_cpus(16), cap_cpus(18)], [2, 16, 16]);
        assert!((1..=16).contains(&host_cpus()));
    }

    #[test]
    fn publish_forms() {
        assert_eq!(
            parse_publish("80", &fixed).unwrap(),
            PortMap {
                host: 40000,
                guest: 80,
                udp: false
            }
        );
        assert_eq!(
            parse_publish("8080:80", &fixed).unwrap(),
            PortMap {
                host: 8080,
                guest: 80,
                udp: false
            }
        );
        assert_eq!(
            parse_publish("127.0.0.1:3000:3000/tcp", &fixed)
                .unwrap()
                .host,
            3000
        );
        assert_eq!(
            parse_publish("127.0.0.1::53/udp", &fixed).unwrap(),
            PortMap {
                host: 40000,
                guest: 53,
                udp: true
            }
        );
        assert!(
            parse_publish("0.0.0.0:80:80", &fixed)
                .unwrap_err()
                .to_string()
                .contains("127.0.0.1 and ::1 only")
        );
        assert!(parse_publish("80/sctp", &fixed).is_err());
        assert!(parse_publish("0", &fixed).is_err());
    }

    #[test]
    fn memory_units() {
        assert_eq!(parse_memory("4g").unwrap(), 4096);
        assert_eq!(parse_memory("512MiB").unwrap(), 512);
        assert_eq!(parse_memory("1073741824").unwrap(), 1024);
        assert!(
            parse_memory("256m")
                .unwrap_err()
                .to_string()
                .contains("at least 512")
        );
        assert!(parse_memory("lots").is_err());
        assert!(parse_memory("99999999999999t").is_err());
    }

    #[test]
    fn default_memory_is_half_clamped() {
        assert_eq!(default_memory_mib(16384), 8192);
        assert_eq!(default_memory_mib(512), 512);
        assert_eq!(default_memory_mib(131072), 32768);
    }

    #[test]
    fn env_from_flags_files_and_host() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(".env");
        std::fs::write(&file, "# comment\nA=1\n\nHOSTONLY\n").unwrap();
        let host = BTreeMap::from([
            ("HOSTONLY".to_string(), "h".to_string()),
            ("B".to_string(), "b".to_string()),
        ]);
        let env = parse_env(
            &["C=3".into(), "B".into(), "MISSING".into()],
            &[file],
            &host,
        )
        .unwrap();
        let pairs: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(
            pairs,
            vec![("A", "1"), ("HOSTONLY", "h"), ("C", "3"), ("B", "b")]
        );
    }

    #[test]
    fn a_malformed_env_line_is_an_error_not_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(".env");
        let host = BTreeMap::new();
        for (text, line) in [("A=1\n=novalue\n", 2), ("# c\n\nnot a name\n", 3)] {
            std::fs::write(&file, text).unwrap();
            let err = parse_env(&[], std::slice::from_ref(&file), &host)
                .unwrap_err()
                .to_string();
            assert!(
                err.starts_with(&format!("{}:{line}: ", file.display())),
                "{err}"
            );
            assert!(err.contains("KEY=VALUE"), "{err}");
        }
        let err = parse_env(&["=x".into()], &[], &host)
            .unwrap_err()
            .to_string();
        assert!(err.starts_with("--env '=x': "), "{err}");
        // A value may hold anything, `=` and spaces included.
        let env = parse_env(&["A=b c=d".into()], &[], &host).unwrap();
        assert_eq!(env, vec![("A".to_string(), "b c=d".to_string())]);
    }

    #[test]
    fn host_facts_are_positive() {
        assert!(host_cpus() >= 1);
        assert!(host_memory_mib().unwrap() >= 512);
        assert_ne!(free_port().unwrap(), 0);
    }
}

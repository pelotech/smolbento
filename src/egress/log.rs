//! `egress.log`'s lines for what the egress process refused: written here, read by `policy log`.

use anyhow::{Context, Result};

use crate::config::Paths;
use crate::smolvm::EgressEvent;

/// `TIME deny HOST:PORT: REASON`. The host is the guest's, so it's capped at a DNS name's length
/// and escaped: a newline or terminal escape in an SNI can't forge or hide log lines.
pub fn deny_line(host: &str, port: u16, reason: &str) -> String {
    let now = humantime::format_rfc3339_seconds(std::time::SystemTime::now());
    format!("{now} deny {}:{port}: {reason}", shown(host))
}

/// A guest's host name, capped and escaped (see `deny_line`).
pub fn shown(host: &str) -> String {
    host.chars()
        .take(253)
        .flat_map(char::escape_debug)
        .collect()
}

/// The last `limit` refusals in `sandbox`'s log; none for a sandbox without hosted egress.
pub fn denied(paths: &Paths, sandbox: &str, limit: usize) -> Result<Vec<EgressEvent>> {
    let file = paths.egress(sandbox).join("egress.log");
    let text = match std::fs::read(&file) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e).with_context(|| format!("reading {}", file.display())),
    };
    Ok((text.lines().rev().filter_map(parse).take(limit)).collect())
}

/// A `deny_line`; `None` for the log's other lines.
fn parse(line: &str) -> Option<EgressEvent> {
    let (time, rest) = line.split_once(" deny ")?;
    humantime::parse_rfc3339(time).ok()?;
    let (dest, reason) = rest.split_once(": ")?;
    Some(EgressEvent {
        timestamp: time.into(),
        operation: "connect".into(),
        dest: dest.into(),
        reason: reason.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::test_paths;

    #[test]
    fn a_guest_name_cant_forge_log_lines() {
        let name = format!("a.com\ndeny x.com:443: forged\u{1b}[2K{}", "z".repeat(400));
        let line = deny_line(&name, 443, "why");
        assert!(!line.contains('\n') && !line.contains('\u{1b}'), "{line}");
        assert!(
            line.contains(r" deny a.com\ndeny x.com:443: forged\u{1b}[2K"),
            "{line}"
        );
        assert!(line.len() < 320, "{line}");
        assert!(line.ends_with(":443: why"), "{line}");
    }

    #[test]
    fn denied_reads_back_the_newest_deny_lines() {
        let (_d, paths) = test_paths();
        assert_eq!(denied(&paths, "a1", 9).unwrap(), []);
        std::fs::create_dir_all(paths.egress("a1")).unwrap();
        let text = [
            &deny_line("old.com", 443, "why"),
            "egress: something else",
            "oops deny b.com:443: no time",
            &deny_line("a.com", 443, "deny rule r-1 (global)"),
            &deny_line("::1", 80, "no allow rule"),
        ]
        .join("\n");
        std::fs::write(paths.egress("a1").join("egress.log"), text).unwrap();
        let got = denied(&paths, "a1", 2).unwrap();
        let got: Vec<_> = (got.iter())
            .map(|e| (e.dest.as_str(), e.reason.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("::1:80", "no allow rule"),
                ("a.com:443", "deny rule r-1 (global)")
            ]
        );
    }
}

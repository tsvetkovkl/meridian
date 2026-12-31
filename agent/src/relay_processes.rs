//! Opt-in, read-only process evidence for a reviewed standalone relay.
//! No D-Bus, commands, process enumeration, or network access.

use std::{io, path::Path};

use crate::{fsutil::host_path, model::HealthCheck};

const CONFIG: &str = "/etc/netmon/realm-units";
const CHECK: &str = "realm-processes";
const MAX_UNITS: usize = 32;

fn lowercase_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn monitor_id(id: &str) -> bool {
    id.strip_prefix("hostmon-")
        .is_some_and(|s| lowercase_hex(s, 24))
}

fn unit_name(name: &str) -> bool {
    name.strip_prefix("netfwd-")
        .and_then(|s| s.strip_suffix(".service"))
        .is_some_and(|s| lowercase_hex(s, 16))
}

fn result(status: &'static str, message: &str) -> HealthCheck {
    HealthCheck {
        name: CHECK.into(),
        status,
        message: message.into(),
    }
}

fn reviewed_units(config: &str) -> Option<Vec<&str>> {
    let mut units = Vec::new();
    for line in config.lines() {
        if units.len() == MAX_UNITS || !unit_name(line) || units.contains(&line) {
            return None;
        }
        units.push(line);
    }
    (!units.is_empty()).then_some(units)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Evidence {
    Running,
    NotRunning,
    Unknown,
}

/// cgroup.events is process evidence only, not a systemd ActiveState or route test.
fn events(text: &str) -> Evidence {
    let mut populated = None;
    let mut frozen = None;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let slot = match fields.next() {
            Some("populated") => &mut populated,
            Some("frozen") => &mut frozen,
            _ => continue,
        };
        let value = match fields.next() {
            Some("0") => false,
            Some("1") => true,
            _ => return Evidence::Unknown,
        };
        if slot.is_some() || fields.next().is_some() {
            return Evidence::Unknown;
        }
        *slot = Some(value);
    }
    match (populated, frozen) {
        (Some(true), Some(false)) => Evidence::Running,
        (Some(false), Some(_)) | (Some(_), Some(true)) => Evidence::NotRunning,
        _ => Evidence::Unknown,
    }
}

/// An absent config leaves old installations unchanged. Only the exact reviewed
/// unit names from the local deployment configuration can be checked.
fn check_with(
    node_id: &str,
    mut read: impl FnMut(&str) -> io::Result<String>,
) -> Option<HealthCheck> {
    if !monitor_id(node_id) {
        return None;
    }
    let config = match read(CONFIG) {
        Ok(value) => value,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return None,
        Err(_) => return Some(result("warn", "Realm process configuration unavailable")),
    };
    let Some(units) = reviewed_units(&config) else {
        return Some(result("warn", "Realm process configuration invalid"));
    };
    let mut unknown = false;
    let mut failed = false;
    for unit in units {
        let path = format!("/sys/fs/cgroup/system.slice/{unit}/cgroup.events");
        match read(&path).map_or(Evidence::Unknown, |text| events(&text)) {
            Evidence::Running => {}
            Evidence::Unknown => unknown = true,
            Evidence::NotRunning => failed = true,
        }
    }
    Some(if failed {
        result("fail", "A reviewed Realm group is empty or frozen")
    } else if unknown {
        result("warn", "Realm process evidence unavailable")
    } else {
        result("pass", "All reviewed Realm groups have live unfrozen processes")
    })
}

pub(crate) fn check(root: &Path, node_id: &str) -> Option<HealthCheck> {
    check_with(node_id, |path| std::fs::read_to_string(host_path(root, path)))
}

mod tcp;

pub(crate) fn tcp_checks(root: &Path, node: &str) -> Vec<HealthCheck> {
    if !monitor_id(node) || root != Path::new("/") {
        return Vec::new();
    }
    tcp::collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "hostmon-0123456789abcdef01234567";
    const UNIT: &str = "netfwd-0123456789abcdef.service";
    const UNIT2: &str = "netfwd-fedcba9876543210.service";

    #[test]
    fn process_evidence_is_not_connectivity() {
        assert_eq!(events("populated 1\nfrozen 0\n"), Evidence::Running);
        assert_eq!(events("populated 0\nfrozen 0\n"), Evidence::NotRunning);
        assert_eq!(events("frozen 1\npopulated 1\n"), Evidence::NotRunning);
        for bad in [
            "",
            "populated 1",
            "populated 2\nfrozen 0",
            "populated 1 0\nfrozen 0",
            "populated 1\npopulated 0\nfrozen 0",
            "populated 1\nfrozen 0\nfrozen 1",
        ] {
            assert_eq!(events(bad), Evidence::Unknown);
        }
        assert_eq!(events("other 23\nfrozen 0\npopulated 1"), Evidence::Running);
    }

    #[test]
    fn only_reviewed_unit_names_are_admitted() {
        assert_eq!(
            reviewed_units(&format!("{UNIT}\n{UNIT2}\n")).unwrap(),
            vec![UNIT, UNIT2]
        );
        for bad in [
            "",
            "other.service",
            "../netfwd-0123456789abcdef.service",
            "netfwd-xyz.service",
        ] {
            assert!(reviewed_units(bad).is_none());
        }
        assert!(reviewed_units(&format!("{UNIT}\n{UNIT}\n")).is_none());
        let too_many = (0..=MAX_UNITS)
            .map(|n| format!("netfwd-{n:016x}.service\n"))
            .collect::<String>();
        assert!(reviewed_units(&too_many).is_none());
    }

    #[test]
    fn non_monitors_and_legacy_monitors_are_unchanged() {
        assert!(check_with("gateway", |_| panic!("unexpected read")).is_none());
        assert!(check_with("hostmon-not-an-id", |_| panic!("unexpected read")).is_none());
        assert!(check_with(ID, |_| Err(io::ErrorKind::NotFound.into())).is_none());
    }

    #[test]
    fn malformed_or_inaccessible_config_never_probes_a_group() {
        let malformed = check_with(ID, |path| {
            assert_eq!(path, CONFIG);
            Ok("../other.service".into())
        })
        .unwrap();
        assert_eq!(malformed.status, "warn");
        let unavailable = check_with(ID, |path| {
            assert_eq!(path, CONFIG);
            Err(io::ErrorKind::PermissionDenied.into())
        })
        .unwrap();
        assert_eq!(unavailable.status, "warn");
    }

    #[test]
    fn only_the_configured_groups_are_read() {
        let path = format!("/sys/fs/cgroup/system.slice/{UNIT}/cgroup.events");
        let probe = |data: &str| {
            check_with(ID, |p| {
                if p == CONFIG {
                    Ok(format!("{UNIT}\n"))
                } else {
                    assert_eq!(p, path.as_str());
                    Ok(data.into())
                }
            })
            .unwrap()
        };
        assert_eq!(probe("populated 1\nfrozen 0").status, "pass");
        assert_eq!(probe("populated 0\nfrozen 0").status, "fail");
        assert_eq!(probe("invalid").status, "warn");
    }

    #[test]
    fn missing_group_is_unknown_not_down() {
        let check = check_with(ID, |path| {
            if path == CONFIG {
                Ok(format!("{UNIT}\n"))
            } else {
                Err(io::ErrorKind::NotFound.into())
            }
        })
        .unwrap();
        assert_eq!(check.status, "warn");
    }

    #[test]
    fn every_reviewed_group_must_pass() {
        let check = check_with(ID, |path| {
            if path == CONFIG {
                Ok(format!("{UNIT}\n{UNIT2}\n"))
            } else if path.contains(UNIT2) {
                Ok("populated 1\nfrozen 1".into())
            } else {
                Ok("populated 1\nfrozen 0".into())
            }
        })
        .unwrap();
        assert_eq!(check.status, "fail");
    }
}

//! One explicitly reviewed hop. No DNS, payloads, endpoint logging or remote commands.
use super::{CONFIG, reviewed_units};
use crate::model::HealthCheck;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

fn sample(name: &str, state: Option<bool>) -> HealthCheck {
    let (status, message) = match state {
        Some(true) => ("pass", "TCP connection established"),
        Some(false) => ("fail", "TCP connection failed"),
        None => ("warn", "TCP evidence unavailable"),
    };
    HealthCheck {
        name: name.into(),
        status,
        message: message.into(),
    }
}

fn endpoints(config: &str, units: &str) -> Option<(SocketAddr, SocketAddr)> {
    let reviewed = reviewed_units(units)?;
    let mut fields = config.split_whitespace();
    if reviewed.len() != 1 || fields.next()? != reviewed[0] {
        return None;
    }
    let local: SocketAddr = fields.next()?.parse().ok()?;
    let peer: SocketAddr = fields.next()?.parse().ok()?;
    if fields.next().is_some()
        || !local.ip().is_loopback()
        || local.port() == 0
        || peer.port() == 0
        || peer.ip().is_loopback()
        || peer.ip().is_unspecified()
        || peer.ip().is_multicast()
    {
        return None;
    }
    Some((local, peer))
}

fn probes(
    pair: Option<(SocketAddr, SocketAddr)>,
    mut connect: impl FnMut(SocketAddr) -> Option<bool>,
) -> Vec<HealthCheck> {
    vec![
        sample("relay-listener", pair.and_then(|(local, _)| connect(local))),
        sample("relay-upstream", pair.and_then(|(_, peer)| connect(peer))),
    ]
}

pub(super) fn collect() -> Vec<HealthCheck> {
    let Some(dir) = std::env::var_os("CREDENTIALS_DIRECTORY") else {
        return Vec::new();
    };
    let path = std::path::PathBuf::from(dir).join("relay-tcp");
    let pair = std::fs::read_to_string(path).ok().and_then(|config| {
        endpoints(&config, &std::fs::read_to_string(CONFIG).ok()?)
    });
    probes(pair, |addr| {
        match TcpStream::connect_timeout(&addr, Duration::from_millis(900)) {
            Ok(_) => Some(true),
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => None,
            Err(_) => Some(false),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const UNIT: &str = "netfwd-0123456789abcdef.service";

    #[test]
    fn only_a_single_bound_hop_is_accepted() {
        for pair in [
            "127.0.0.1:443 192.0.2.7:1234",
            "[::1]:443 [2001:db8::1]:1234",
        ] {
            let config = format!("{UNIT} {pair}");
            assert!(endpoints(&config, UNIT).is_some());
            assert!(endpoints(&config, "netfwd-1123456789abcdef.service").is_none());
        }
        for pair in [
            "127.0.0.1:0 192.0.2.7:1234",
            "192.0.2.1:443 192.0.2.7:1234",
            "127.0.0.1:443 invalid:1234",
            "127.0.0.1:443 127.0.0.1:1234",
            "127.0.0.1:443 192.0.2.7:1234 extra",
        ] {
            assert!(endpoints(&format!("{UNIT} {pair}"), UNIT).is_none());
        }
    }

    #[test]
    fn independent_results_never_disclose_targets() {
        let config = format!("{UNIT} 127.0.0.1:443 192.0.2.7:1234");
        let checks = probes(endpoints(&config, UNIT), |addr| {
            Some(addr.ip().is_loopback())
        });
        assert_eq!(checks[0].status, "pass");
        assert_eq!(checks[1].status, "fail");
        assert!(!format!("{checks:?}").contains("192.0.2.7"));
        let unknown = probes(None, |_| panic!("unexpected probe"));
        assert!(unknown.iter().all(|c| c.status == "warn"));
    }
}

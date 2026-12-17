//! Small helpers shared by the transport implementation.
//!
//! Unlike the rest of the component, this module has no WIT bindings behind
//! it, so it is compiled for every target and its tests run on a host build
//! (see `lib.rs` for why everything else is `wasm32`-only). Its callers all
//! live in the gated modules, hence the blanket `dead_code` allow: on a host
//! target only the tests use these.
#![allow(dead_code)]

/// Strip a `nats://` or `tls://` scheme prefix (if present) from a cluster
/// URL, returning the bare `host:port` string that `wstd::net::TcpStream`
/// (via `std::net::ToSocketAddrs`) expects.
///
/// Only literal IP:port addresses are guaranteed to resolve inside a WASM
/// component (WASI 0.2 has no DNS resolution interface in this WIT
/// version) — hostname resolution support is tracked as a future
/// enhancement once `wasi:sockets` (or a higher-level resolver interface)
/// gains one.
pub fn strip_scheme(url: &str) -> &str {
    url.split_once("://").map(|(_, rest)| rest).unwrap_or(url)
}

/// Generate a short random hex string suitable for use as a NATS
/// subscription id or inbox-subject suffix. Sourced from the same
/// `getrandom`-backed `OsRng` that `crate::identity::Identity`
/// uses for key generation — not itself security-sensitive (subscription
/// ids are not secret), just reused for consistency.
pub fn random_hex_suffix(len_bytes: usize) -> String {
    use rand::RngCore;
    let mut bytes = vec![0u8; len_bytes];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Parse a bare `"host:port"` string (scheme already stripped by the
/// caller) into a literal IPv4 octet array + port. Returns an error for
/// anything that isn't a literal dotted-quad IPv4 address — see the
/// module docs' note on WASI 0.2's lack of a DNS resolution interface.
pub fn parse_ipv4_host_port(addr: &str) -> Result<([u8; 4], u16), String> {
    let (host, port_str) = addr
        .rsplit_once(':')
        .ok_or_else(|| format!("expected host:port, got '{addr}'"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|e| format!("invalid port '{port_str}': {e}"))?;
    let mut octets = [0u8; 4];
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() != 4 {
        return Err(format!(
            "expected a literal IPv4 address (WASI 0.2 has no DNS resolution interface available to this component), got '{host}'"
        ));
    }
    for (i, part) in parts.iter().enumerate() {
        octets[i] = part
            .parse()
            .map_err(|e| format!("invalid IPv4 octet '{part}': {e}"))?;
    }
    Ok((octets, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_scheme() {
        assert_eq!(strip_scheme("nats://127.0.0.1:4222"), "127.0.0.1:4222");
        assert_eq!(strip_scheme("127.0.0.1:4222"), "127.0.0.1:4222");
    }

    #[test]
    fn parses_literal_ipv4_host_port() {
        assert_eq!(
            parse_ipv4_host_port("127.0.0.1:4222").unwrap(),
            ([127, 0, 0, 1], 4222)
        );
    }

    #[test]
    fn rejects_hostname() {
        assert!(parse_ipv4_host_port("localhost:4222").is_err());
    }
}

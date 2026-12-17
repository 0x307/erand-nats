//! Strict CIDR ranges for per-range limit overrides (`ip_overrides`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Upper bound for the number of override entries of one table.
pub const MAX_CIDR_OVERRIDES: usize = 256;

/// A validated CIDR range (host bits zero).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    net: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Parses a strict CIDR (`a.b.c.d/p` or `v6/p`) rejecting non-zero host bits and IPv4-mapped IPv6 ranges.
    pub fn parse(s: &str) -> Result<Self, String> {
        if s.is_empty() || s.len() > 64 || !s.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("cidr must be 1..=64 printable ASCII bytes".into());
        }
        let (addr, prefix) = s
            .split_once('/')
            .ok_or_else(|| format!("cidr `{s}` needs an explicit /prefix"))?;
        if prefix.is_empty()
            || prefix.len() > 3
            || !prefix.bytes().all(|b| b.is_ascii_digit())
            || (prefix.len() > 1 && prefix.starts_with('0'))
        {
            return Err(format!("cidr `{s}`: malformed prefix length"));
        }
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| format!("cidr `{s}`: malformed prefix length"))?;
        let net: IpAddr = addr
            .parse()
            .map_err(|_| format!("cidr `{s}`: not an IPv4 / IPv6 address"))?;
        let max = match net {
            IpAddr::V4(_) => 32,
            IpAddr::V6(v6) => {
                if v6.to_ipv4_mapped().is_some() {
                    return Err(format!(
                        "cidr `{s}`: IPv4-mapped IPv6 ranges are refused; write the IPv4 range"
                    ));
                }
                128
            }
        };
        if prefix > max {
            return Err(format!("cidr `{s}`: prefix length must be 0..={max}"));
        }
        let c = Cidr { net, prefix };
        if c.masked(net) != net {
            return Err(format!(
                "cidr `{s}`: host bits are set (write the network address, e.g. `{}/{prefix}`)",
                c.masked(net)
            ));
        }
        Ok(c)
    }

    fn masked(&self, ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V4(v4) => {
                let m = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & m))
            }
            IpAddr::V6(v6) => {
                let m = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & m))
            }
        }
    }

    /// `true` when `ip` (IPv4-mapped IPv6 canonicalised to IPv4) lies in the range.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        match (self.net, ip) {
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
                self.masked(ip) == self.net
            }
            _ => false,
        }
    }

    /// Prefix length.
    pub fn prefix(&self) -> u8 {
        self.prefix
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.net, self.prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_cidr_parsing_and_contains() {
        for good in [
            "10.0.0.0/8",
            "198.51.100.0/24",
            "0.0.0.0/0",
            "2001:db8::/32",
            "::/0",
        ] {
            assert!(Cidr::parse(good).is_ok(), "{good}");
        }
        for bad in [
            "10.0.0.1/8",
            "10.0.0.0",
            "10.0.0.0/33",
            "10.0.0.0/08",
            "::ffff:10.0.0.0/104",
            "",
        ] {
            assert!(Cidr::parse(bad).is_err(), "{bad}");
        }
        let c = Cidr::parse("198.51.100.0/24").unwrap();
        assert!(c.contains("198.51.100.255".parse().unwrap()));
        assert!(c.contains("::ffff:198.51.100.9".parse().unwrap()));
        assert!(!c.contains("198.51.101.0".parse().unwrap()));
    }
}

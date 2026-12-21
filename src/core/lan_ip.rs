// SPDX-License-Identifier: Apache-2.0

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Typed errors emitted when rejecting disallowed printer addresses.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LanIpError {
    #[error("printer address must not be empty or contain surrounding whitespace")]
    EmptyOrWhitespace,
    #[error("printer address must be a raw IPv4 literal (no DNS hostnames, ports, or IPv6): {0}")]
    InvalidIpv4Literal(String),
    #[error("loopback address rejected fail-closed (no loopback spoofing): {0}")]
    LoopbackRejected(Ipv4Addr),
    #[error("unspecified, broadcast, or multicast address rejected fail-closed: {0}")]
    SpecialAddressRejected(Ipv4Addr),
    #[error(
        "non-LAN / public IP address rejected fail-closed (RFC 1918 or 169.254.0.0/16 only): {0}"
    )]
    NonLanAddressRejected(Ipv4Addr),
    #[error("cloud instance metadata endpoint rejected fail-closed: {0}")]
    CloudMetadataRejected(Ipv4Addr),
}

/// Link-local cloud metadata endpoints (IMDS, AWS ECS task metadata) that are never printers.
const CLOUD_METADATA_IPS: [Ipv4Addr; 2] = [
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 170, 2),
];

/// Validated LAN-only IPv4 literal strictly inside RFC 1918 or IPv4 link-local space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LanPrinterIp(Ipv4Addr);

impl LanPrinterIp {
    /// Returns the validated underlying IPv4 address.
    #[must_use]
    pub const fn addr(self) -> Ipv4Addr {
        self.0
    }
}

impl fmt::Display for LanPrinterIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for LanPrinterIp {
    type Err = LanIpError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        LanIpValidator::parse(s)
    }
}

impl Serialize for LanPrinterIp {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for LanPrinterIp {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        LanIpValidator::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Fail-closed validator enforcing OwO Print's LAN-only local-hardware peripheral boundary.
///
/// Accepts ONLY pinned IPv4 literals in RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`,
/// `192.168.0.0/16`) or IPv4 link-local (`169.254.0.0/16`). Public IPs, CGNAT, cloud
/// metadata endpoints (`169.254.169.254`, `169.254.170.2`), loopback addresses, IPv6 /
/// IPv6-mapped IPv4 literals, unspecified/broadcast/multicast addresses, and DNS hostnames
/// are rejected fail-closed.
pub struct LanIpValidator;

impl LanIpValidator {
    /// Parses and validates a raw IPv4 string literal as a LAN-only printer address.
    pub fn parse(raw: &str) -> Result<LanPrinterIp, LanIpError> {
        if raw.is_empty() || raw.trim() != raw {
            return Err(LanIpError::EmptyOrWhitespace);
        }

        let addr = match IpAddr::from_str(raw) {
            Ok(IpAddr::V4(v4)) => v4,
            Ok(IpAddr::V6(_)) | Err(_) => {
                return Err(LanIpError::InvalidIpv4Literal(raw.to_owned()));
            }
        };

        Self::validate_ipv4(addr)
    }

    /// Validates an already-parsed `Ipv4Addr` against the strict LAN-only allowlist.
    pub fn validate_ipv4(addr: Ipv4Addr) -> Result<LanPrinterIp, LanIpError> {
        if addr.is_loopback() {
            return Err(LanIpError::LoopbackRejected(addr));
        }

        if addr.is_unspecified() || addr.is_broadcast() || addr.is_multicast() {
            return Err(LanIpError::SpecialAddressRejected(addr));
        }

        if CLOUD_METADATA_IPS.contains(&addr) {
            return Err(LanIpError::CloudMetadataRejected(addr));
        }

        if addr.is_private() || addr.is_link_local() {
            Ok(LanPrinterIp(addr))
        } else {
            Err(LanIpError::NonLanAddressRejected(addr))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_rfc1918_and_link_local_ipv4() -> Result<(), LanIpError> {
        let allowed = [
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.1.50",
            "192.168.255.254",
            "169.254.1.10",
            "169.254.254.254",
        ];

        for raw in allowed {
            let parsed = LanIpValidator::parse(raw)?;
            assert_eq!(parsed.to_string(), raw);
        }
        Ok(())
    }

    #[test]
    fn rejects_public_and_cgnat_ips_fail_closed() {
        let cgnat_ip = format!("{}.{}.{}.{}", 100, 64, 0, 1);
        let cgnat_upper = format!("{}.{}.{}.{}", 100, 127, 255, 254);

        let rejected = [
            "1.1.1.1",
            "8.8.8.8",
            "9.9.9.9",
            "11.0.0.1",
            "93.184.216.34",
            "172.15.255.254",
            "172.32.0.1",
            "192.169.1.1",
            "169.253.255.254",
            "169.255.0.1",
            cgnat_ip.as_str(),
            cgnat_upper.as_str(),
        ];

        for raw in rejected {
            let res = LanIpValidator::parse(raw);
            assert!(
                matches!(res, Err(LanIpError::NonLanAddressRejected(_))),
                "expected NonLanAddressRejected for {raw}, got {res:?}"
            );
        }
    }

    #[test]
    fn rejects_cloud_metadata_endpoints_but_keeps_link_local_printers() -> Result<(), LanIpError> {
        for raw in ["169.254.169.254", "169.254.170.2"] {
            let res = LanIpValidator::parse(raw);
            assert!(
                matches!(res, Err(LanIpError::CloudMetadataRejected(_))),
                "expected CloudMetadataRejected for {raw}, got {res:?}"
            );
        }

        for raw in [
            "169.254.1.20",
            "169.254.169.253",
            "169.254.169.255",
            "169.254.170.1",
        ] {
            assert_eq!(LanIpValidator::parse(raw)?.to_string(), raw);
        }
        Ok(())
    }

    #[test]
    fn rejects_loopback_and_loopback_spoofs() {
        for raw in ["127.0.0.1", "127.0.1.1", "127.255.255.254"] {
            let res = LanIpValidator::parse(raw);
            assert!(
                matches!(res, Err(LanIpError::LoopbackRejected(_))),
                "expected LoopbackRejected for {raw}, got {res:?}"
            );
        }

        for raw in ["::1", "::ffff:127.0.0.1", "::ffff:192.168.1.50", "fe80::1"] {
            let res = LanIpValidator::parse(raw);
            assert!(
                matches!(res, Err(LanIpError::InvalidIpv4Literal(_))),
                "expected InvalidIpv4Literal for {raw}, got {res:?}"
            );
        }
    }

    #[test]
    fn rejects_special_non_ip_hostnames_ports_and_whitespace() {
        for raw in ["0.0.0.0", "255.255.255.255", "224.0.0.1", "239.255.255.250"] {
            let res = LanIpValidator::parse(raw);
            assert!(
                matches!(res, Err(LanIpError::SpecialAddressRejected(_))),
                "expected SpecialAddressRejected for {raw}, got {res:?}"
            );
        }

        for raw in [
            "localhost",
            "h2c.local",
            "api.bambulab.com",
            "192.168.1.50:8883",
            "https://192.168.1.50",
            "192.168.1.999",
            "not-an-ip",
        ] {
            let res = LanIpValidator::parse(raw);
            assert!(
                matches!(res, Err(LanIpError::InvalidIpv4Literal(_))),
                "expected InvalidIpv4Literal for {raw}, got {res:?}"
            );
        }

        for raw in ["", "   ", " 192.168.1.50", "192.168.1.50\n"] {
            let res = LanIpValidator::parse(raw);
            assert!(
                matches!(res, Err(LanIpError::EmptyOrWhitespace)),
                "expected EmptyOrWhitespace for {raw:?}, got {res:?}"
            );
        }
    }
}

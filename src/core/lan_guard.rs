// SPDX-License-Identifier: Apache-2.0

//! Fail-closed RFC 1918 and IPv4 link-local firewall guard for local printer traffic.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::core::error::PrintError;
use crate::core::lan_ip::{LanIpError, LanIpValidator, LanPrinterIp};

/// Validated LAN IPv4 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LanIp(Ipv4Addr);

impl LanIp {
    /// Returns the underlying validated IPv4 address.
    #[must_use]
    pub const fn addr(self) -> Ipv4Addr {
        self.0
    }
}

impl fmt::Display for LanIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl From<LanPrinterIp> for LanIp {
    fn from(ip: LanPrinterIp) -> Self {
        Self(ip.addr())
    }
}

impl TryFrom<LanIp> for LanPrinterIp {
    type Error = LanIpError;

    fn try_from(ip: LanIp) -> Result<Self, Self::Error> {
        LanIpValidator::validate_ipv4(ip.0)
    }
}

impl FromStr for LanIp {
    type Err = PrintError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        LanGuard::strict().parse_ip(s)
    }
}

impl Serialize for LanIp {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for LanIp {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        LanGuard::strict()
            .parse_ip(&raw)
            .map_err(serde::de::Error::custom)
    }
}

/// Validated LAN socket address (`LanIp` + non-zero port).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LanSocketAddr {
    ip: LanIp,
    port: u16,
}

impl LanSocketAddr {
    /// Returns the validated LAN IP address.
    #[must_use]
    pub const fn ip(self) -> LanIp {
        self.ip
    }

    /// Returns the validated non-zero port.
    #[must_use]
    pub const fn port(self) -> u16 {
        self.port
    }

    /// Derives a new validated `LanSocketAddr` on the same `LanIp` with a non-zero port.
    pub fn with_port(self, port: u16) -> Result<Self, PrintError> {
        if port == 0 {
            return Err(PrintError::InvalidLanAddress(
                "printer port must be non-zero (1..=65535)".to_owned(),
            ));
        }
        Ok(Self { ip: self.ip, port })
    }

    /// Converts into a standard `SocketAddr`.
    #[must_use]
    pub const fn to_socket_addr(self) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(self.ip.addr(), self.port))
    }
}

impl fmt::Display for LanSocketAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.ip, self.port)
    }
}

/// Fail-closed firewall guard enforcing strict LAN-only IPv4 peripheral addressing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanGuard {
    #[cfg(any(test, feature = "test-loopback"))]
    allow_loopback: bool,
}

impl Default for LanGuard {
    fn default() -> Self {
        Self::strict()
    }
}

impl LanGuard {
    /// Strict production guard allowing only RFC 1918 and IPv4 link-local (`169.254.0.0/16`).
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            #[cfg(any(test, feature = "test-loopback"))]
            allow_loopback: false,
        }
    }

    /// Build-time gated test guard that additionally allows IPv4 loopback (`127.0.0.0/8`)
    /// strictly for local mock TLS/MQTT/FTPS/camera integration tests.
    #[cfg(any(test, feature = "test-loopback"))]
    #[must_use]
    pub const fn allow_loopback_for_tests() -> Self {
        Self {
            allow_loopback: true,
        }
    }

    /// Validates an `IpAddr` against the guard's allowlist.
    pub fn validate_ip(&self, addr: IpAddr) -> Result<LanIp, PrintError> {
        match addr {
            IpAddr::V6(v6) => Err(PrintError::NonLanAddressRejected(format!(
                "IPv6 address rejected fail-closed (IPv4 LAN literals only): {v6}"
            ))),
            IpAddr::V4(v4) => match LanIpValidator::validate_ipv4(v4) {
                Ok(lan_ip) => Ok(LanIp::from(lan_ip)),
                #[cfg(any(test, feature = "test-loopback"))]
                Err(LanIpError::LoopbackRejected(loopback)) if self.allow_loopback => {
                    Ok(LanIp(loopback))
                }
                Err(err) => Err(PrintError::NonLanAddressRejected(err.to_string())),
            },
        }
    }

    /// Parses and validates a raw IP literal without performing DNS resolution.
    pub fn parse_ip(&self, raw: &str) -> Result<LanIp, PrintError> {
        if raw.is_empty() || raw.trim() != raw {
            return Err(PrintError::InvalidLanAddress(
                "printer address must not be empty or contain surrounding whitespace".to_owned(),
            ));
        }

        let ip = IpAddr::from_str(raw).map_err(|_| {
            PrintError::InvalidLanAddress(format!(
                "printer address must be a raw IPv4 literal (no DNS hostnames, ports, or URLs): {raw}"
            ))
        })?;

        self.validate_ip(ip)
    }

    /// Validates an already-parsed `SocketAddr` (rejects port 0 and disallowed IPs).
    pub fn validate_socket_addr(&self, addr: SocketAddr) -> Result<LanSocketAddr, PrintError> {
        let ip = self.validate_ip(addr.ip())?;
        self.socket_addr(ip, addr.port())
    }

    /// Parses and validates a raw `ip:port` literal without DNS resolution.
    pub fn parse_socket_addr(&self, raw: &str) -> Result<LanSocketAddr, PrintError> {
        if raw.is_empty() || raw.trim() != raw {
            return Err(PrintError::InvalidLanAddress(
                "socket address must not be empty or contain surrounding whitespace".to_owned(),
            ));
        }

        let sock = SocketAddr::from_str(raw).map_err(|_| {
            PrintError::InvalidLanAddress(format!(
                "socket address must be a raw IPv4:port literal (no DNS hostnames): {raw}"
            ))
        })?;

        self.validate_socket_addr(sock)
    }

    /// Constructs a validated `LanSocketAddr`, re-checking `ip` against this guard and requiring a
    /// non-zero port.
    pub fn socket_addr(&self, ip: LanIp, port: u16) -> Result<LanSocketAddr, PrintError> {
        let validated_ip = self.validate_ip(IpAddr::V4(ip.addr()))?;
        LanSocketAddr {
            ip: validated_ip,
            port: 1,
        }
        .with_port(port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_test_loopback_guard_allows_ipv4_loopback_and_blocks_all_else() -> Result<(), PrintError>
    {
        let guard = LanGuard::allow_loopback_for_tests();
        let loopback = guard.parse_ip("127.0.0.1")?;
        assert_eq!(loopback.addr(), Ipv4Addr::LOCALHOST);
        assert_eq!(
            LanPrinterIp::try_from(loopback),
            Err(LanIpError::LoopbackRejected(Ipv4Addr::LOCALHOST))
        );

        let ftps_ctrl = guard.socket_addr(loopback, 990)?;
        let pasv_data = ftps_ctrl.with_port(50001)?;
        assert_eq!(pasv_data.ip(), loopback);
        assert_eq!(pasv_data.port(), 50001);
        assert!(matches!(
            ftps_ctrl.with_port(0),
            Err(PrintError::InvalidLanAddress(_))
        ));

        let toml_loopback = r#"ip = "127.0.0.1""#;
        #[derive(Deserialize)]
        struct Wrapper {
            #[allow(dead_code)]
            ip: LanIp,
        }
        assert!(toml::from_str::<Wrapper>(toml_loopback).is_err());

        assert!(matches!(
            LanGuard::strict().socket_addr(loopback, 8883),
            Err(PrintError::NonLanAddressRejected(_))
        ));

        for bad in ["::1", "::ffff:127.0.0.1", "8.8.8.8"] {
            assert!(matches!(
                guard.parse_ip(bad),
                Err(PrintError::NonLanAddressRejected(_))
            ));
        }

        Ok(())
    }
}

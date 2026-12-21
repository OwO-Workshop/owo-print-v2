// SPDX-License-Identifier: Apache-2.0

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

const MAX_PRINTER_ID_LEN: usize = 32;

/// Typed errors emitted when validating a `PrinterId`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PrinterIdError {
    #[error("printer id must not be empty")]
    Empty,
    #[error("printer id exceeds maximum length of {MAX_PRINTER_ID_LEN} characters: {0}")]
    TooLong(usize),
    #[error("printer id must match ^[a-z0-9][a-z0-9_-]{{0,31}}$: {0:?}")]
    InvalidCharacters(String),
}

/// Canonical non-empty lowercase printer identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PrinterId(String);

impl PrinterId {
    /// Parses and validates a printer ID against `^[a-z0-9][a-z0-9_-]{0,31}$`.
    pub fn parse(raw: &str) -> Result<Self, PrinterIdError> {
        if raw.is_empty() {
            return Err(PrinterIdError::Empty);
        }
        if raw.len() > MAX_PRINTER_ID_LEN {
            return Err(PrinterIdError::TooLong(raw.len()));
        }

        let mut bytes = raw.bytes();
        let Some(first) = bytes.next() else {
            return Err(PrinterIdError::Empty);
        };
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            return Err(PrinterIdError::InvalidCharacters(raw.to_owned()));
        }
        if !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
            return Err(PrinterIdError::InvalidCharacters(raw.to_owned()));
        }

        Ok(Self(raw.to_owned()))
    }

    /// Borrows the validated printer ID string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PrinterId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for PrinterId {
    type Err = PrinterIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for PrinterId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for PrinterId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_printer_ids() -> Result<(), PrinterIdError> {
        for raw in ["h2c", "h2c-desk", "bambu_h2c_01", "a", "0", "p1s-rack_2"] {
            let id = PrinterId::parse(raw)?;
            assert_eq!(id.as_str(), raw);
        }
        let max_len = "a".repeat(MAX_PRINTER_ID_LEN);
        let id = PrinterId::parse(&max_len)?;
        assert_eq!(id.as_str(), max_len);
        Ok(())
    }

    #[test]
    fn rejects_invalid_printer_ids() {
        assert_eq!(PrinterId::parse(""), Err(PrinterIdError::Empty));
        let too_long = "a".repeat(MAX_PRINTER_ID_LEN + 1);
        assert_eq!(
            PrinterId::parse(&too_long),
            Err(PrinterIdError::TooLong(MAX_PRINTER_ID_LEN + 1))
        );
        for bad in ["H2C", "-h2c", "_h2c", "h2c.desk", "../escape", "h2c/1"] {
            assert!(matches!(
                PrinterId::parse(bad),
                Err(PrinterIdError::InvalidCharacters(_))
            ));
        }
    }
}

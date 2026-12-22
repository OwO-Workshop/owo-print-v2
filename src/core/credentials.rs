// SPDX-License-Identifier: Apache-2.0

//! Zeroizing printer access code credentials and macOS Keychain storage.

use std::collections::HashMap;
use std::fmt;
use std::sync::RwLock;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::core::error::PrintError;

/// Default macOS Keychain service name for OwO Print printer access codes.
pub const DEFAULT_KEYCHAIN_SERVICE: &str = "dev.constdecimalserrno.owo-print";

/// Minimum character length of a validated printer serial number.
pub const MIN_PRINTER_SERIAL_LEN: usize = 4;

/// Maximum character length of a validated printer serial number.
pub const MAX_PRINTER_SERIAL_LEN: usize = 64;

/// Minimum character length of a validated `keychain_account` alias.
pub const MIN_KEYCHAIN_ACCOUNT_LEN: usize = 1;

/// Maximum character length of a validated `keychain_account` alias.
pub const MAX_KEYCHAIN_ACCOUNT_LEN: usize = 64;

/// Maximum byte length of a validated printer LAN access code.
const MAX_ACCESS_CODE_LEN: usize = 32;

/// Exact character length of a Bambu Lab LAN-mode access code.
const BAMBU_LAN_CODE_LEN: usize = 8;

/// Maximum byte length of a macOS Keychain service identifier.
#[cfg(target_os = "macos")]
const MAX_KEYCHAIN_SERVICE_LEN: usize = 128;

/// Lowest printable non-whitespace ASCII byte (`'!'`).
const MIN_PRINTABLE_ASCII: u8 = 0x21;

/// Highest printable non-whitespace ASCII byte (`'~'`).
const MAX_PRINTABLE_ASCII: u8 = 0x7E;

/// Secret printer LAN Access Code. Zeroized on drop, never displayed or serialized.
#[derive(Clone)]
pub struct AccessCode(String);

impl Zeroize for AccessCode {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for AccessCode {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for AccessCode {}

impl fmt::Debug for AccessCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessCode(\"[REDACTED]\")")
    }
}

impl AccessCode {
    /// Validates and wraps a raw access code string, zeroizing the buffer on failure.
    pub fn new(mut raw: String) -> Result<Self, PrintError> {
        if raw.is_empty() {
            raw.zeroize();
            return Err(PrintError::InvalidAccessCode(
                "access code must not be empty".to_owned(),
            ));
        }
        if raw.len() > MAX_ACCESS_CODE_LEN {
            let len = raw.len();
            raw.zeroize();
            return Err(PrintError::InvalidAccessCode(format!(
                "access code exceeds maximum length of {MAX_ACCESS_CODE_LEN} bytes (got {len})"
            )));
        }
        if !raw
            .bytes()
            .all(|b| (MIN_PRINTABLE_ASCII..=MAX_PRINTABLE_ASCII).contains(&b))
        {
            raw.zeroize();
            return Err(PrintError::InvalidAccessCode(
                "access code must contain only printable ASCII without whitespace or control characters"
                    .to_owned(),
            ));
        }
        Ok(Self(raw))
    }

    /// Parses and validates an access code from a string slice.
    pub fn parse(raw: &str) -> Result<Self, PrintError> {
        Self::new(raw.to_owned())
    }

    /// Exposes the secret access code strictly at the point of authentication.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Returns `true` if the code matches Bambu Lab's 8-character ASCII alphanumeric LAN format.
    #[must_use]
    pub fn is_bambu_lan_format(&self) -> bool {
        self.0.len() == BAMBU_LAN_CODE_LEN && self.0.bytes().all(|b| b.is_ascii_alphanumeric())
    }
}

/// Validates a printer device serial against `^[A-Za-z0-9_-]{4,64}$`.
pub fn validate_printer_serial(serial: &str) -> Result<(), PrintError> {
    if !(MIN_PRINTER_SERIAL_LEN..=MAX_PRINTER_SERIAL_LEN).contains(&serial.len()) {
        return Err(PrintError::ConfigError(format!(
            "printer serial must be {MIN_PRINTER_SERIAL_LEN}..={MAX_PRINTER_SERIAL_LEN} characters"
        )));
    }
    if !serial
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(PrintError::ConfigError(format!(
            "printer serial must match ^[A-Za-z0-9_-]{{{MIN_PRINTER_SERIAL_LEN},{MAX_PRINTER_SERIAL_LEN}}}$"
        )));
    }
    Ok(())
}

/// Validates a `keychain_account` alias against `^[a-z0-9][a-z0-9._-]{0,63}$`.
pub fn validate_keychain_account(account: &str) -> Result<(), PrintError> {
    let ok = (MIN_KEYCHAIN_ACCOUNT_LEN..=MAX_KEYCHAIN_ACCOUNT_LEN).contains(&account.len())
        && account
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && account
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
    if !ok {
        return Err(PrintError::ConfigError(
            "keychain_account must match ^[a-z0-9][a-z0-9._-]{0,63}$".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a Keychain lookup key: accepts either a valid printer serial or a valid `keychain_account` alias.
fn validate_keychain_key(key: &str) -> Result<(), PrintError> {
    if validate_printer_serial(key).is_ok() || validate_keychain_account(key).is_ok() {
        return Ok(());
    }
    Err(PrintError::KeychainError(format!(
        "keychain key must match printer serial (^[A-Za-z0-9_-]{{{MIN_PRINTER_SERIAL_LEN},{MAX_PRINTER_SERIAL_LEN}}}$) or keychain_account (^[a-z0-9][a-z0-9._-]{{0,63}}$)"
    )))
}

/// Thread-safe credential storage boundary for printer LAN Access Codes.
pub trait CredentialStore: Send + Sync {
    /// Stores or updates a printer's access code keyed by validated device serial or account alias.
    fn set_access_code(&self, serial: &str, code: &AccessCode) -> Result<(), PrintError>;

    /// Retrieves a printer's access code, or `Ok(None)` when absent.
    fn get_access_code(&self, serial: &str) -> Result<Option<AccessCode>, PrintError>;

    /// Deletes a printer's access code; missing entries succeed idempotently.
    fn delete_access_code(&self, serial: &str) -> Result<(), PrintError>;

    /// Returns `true` when an access code entry exists for `serial`, without returning the secret.
    fn has_access_code(&self, serial: &str) -> Result<bool, PrintError> {
        Ok(self.get_access_code(serial)?.is_some())
    }
}

/// Stores `code` under `key` and verifies it can be read back identically (zeroizing the read-back copy).
pub fn store_and_verify_access_code(
    store: &dyn CredentialStore,
    key: &str,
    code: &AccessCode,
) -> Result<(), PrintError> {
    store.set_access_code(key, code)?;
    let round_trip = store.get_access_code(key)?.ok_or_else(|| {
        PrintError::KeychainError(format!(
            "credential verification failed: stored access code for '{key}' was not found"
        ))
    })?;
    let matches = round_trip.expose_secret() == code.expose_secret();
    drop(round_trip);
    if !matches {
        return Err(PrintError::KeychainError(format!(
            "credential verification failed: read-back mismatch for '{key}'"
        )));
    }
    Ok(())
}

/// Thread-safe in-memory credential store for deterministic tests and simulations.
#[derive(Default)]
pub struct InMemoryCredentialStore {
    entries: RwLock<HashMap<String, AccessCode>>,
}

impl fmt::Debug for InMemoryCredentialStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryCredentialStore")
            .finish_non_exhaustive()
    }
}

impl InMemoryCredentialStore {
    /// Creates an empty in-memory credential store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl CredentialStore for InMemoryCredentialStore {
    fn set_access_code(&self, serial: &str, code: &AccessCode) -> Result<(), PrintError> {
        validate_keychain_key(serial)?;
        let mut guard = self.entries.write().map_err(|_| {
            PrintError::KeychainError("in-memory credential store lock poisoned".to_owned())
        })?;
        guard.insert(serial.to_owned(), code.clone());
        Ok(())
    }

    fn get_access_code(&self, serial: &str) -> Result<Option<AccessCode>, PrintError> {
        validate_keychain_key(serial)?;
        let guard = self.entries.read().map_err(|_| {
            PrintError::KeychainError("in-memory credential store lock poisoned".to_owned())
        })?;
        Ok(guard.get(serial).cloned())
    }

    fn delete_access_code(&self, serial: &str) -> Result<(), PrintError> {
        validate_keychain_key(serial)?;
        let mut guard = self.entries.write().map_err(|_| {
            PrintError::KeychainError("in-memory credential store lock poisoned".to_owned())
        })?;
        let _ = guard.remove(serial);
        Ok(())
    }

    fn has_access_code(&self, serial: &str) -> Result<bool, PrintError> {
        validate_keychain_key(serial)?;
        let guard = self.entries.read().map_err(|_| {
            PrintError::KeychainError("in-memory credential store lock poisoned".to_owned())
        })?;
        Ok(guard.contains_key(serial))
    }
}

/// macOS Keychain credential store backed by `Security.framework` with
/// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and `kSecAttrSynchronizable = false`.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone)]
pub struct MacOsKeychainStore {
    service: String,
}

#[cfg(target_os = "macos")]
impl Default for MacOsKeychainStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "macos")]
impl MacOsKeychainStore {
    /// Creates a store targeting the default OwO Print Keychain service.
    #[must_use]
    pub fn new() -> Self {
        Self {
            service: DEFAULT_KEYCHAIN_SERVICE.to_owned(),
        }
    }

    /// Creates a store targeting a custom Keychain service (useful for isolated tests).
    #[must_use]
    pub fn with_service(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    /// Returns the configured Keychain service name.
    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }

    fn account_for_serial(serial: &str) -> Result<String, PrintError> {
        validate_keychain_key(serial)?;
        Ok(format!("printer:{serial}"))
    }

    fn validate_service(&self) -> Result<(), PrintError> {
        if self.service.is_empty() || self.service.len() > MAX_KEYCHAIN_SERVICE_LEN {
            return Err(PrintError::KeychainError(format!(
                "keychain service name must be 1..={MAX_KEYCHAIN_SERVICE_LEN} bytes"
            )));
        }
        if !self
            .service
            .bytes()
            .all(|b| (MIN_PRINTABLE_ASCII..=MAX_PRINTABLE_ASCII).contains(&b))
        {
            return Err(PrintError::KeychainError(
                "keychain service name must contain only printable non-whitespace ASCII".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod macos_keychain {
    use std::ptr;

    use core_foundation::base::{CFType, CFTypeRef, OSStatus, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::data::CFData;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::string::{CFString, CFStringRef};
    use security_framework::base::Error as SecError;
    use security_framework_sys::access_control::kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
    use security_framework_sys::base::{errSecDuplicateItem, errSecItemNotFound, errSecSuccess};
    use security_framework_sys::item::{
        kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecClass,
        kSecClassGenericPassword, kSecMatchLimit, kSecReturnData, kSecValueData,
    };
    use security_framework_sys::keychain_item::{
        SecItemAdd, SecItemCopyMatching, SecItemDelete, SecItemUpdate,
    };
    use zeroize::Zeroize;

    use super::{AccessCode, CredentialStore, MAX_ACCESS_CODE_LEN, MacOsKeychainStore};
    use crate::core::error::PrintError;

    // SAFETY: `kSecAttrAccessible` and `kSecMatchLimitOne` are immutable global `CFStringRef`
    // constants exported by Apple's `Security.framework` (`SecItem.h`), omitted from
    // `security-framework-sys`, and remain valid for the entire lifetime of the process.
    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecAttrAccessible: CFStringRef;
        static kSecMatchLimitOne: CFStringRef;
    }

    fn map_sec_status(op: &str, status: OSStatus) -> PrintError {
        let sec_err = SecError::from_code(status);
        PrintError::KeychainError(format!("{op} failed (OSStatus {status}): {sec_err}"))
    }

    fn base_query_pairs(service: &str, account: &str) -> Vec<(CFString, CFType)> {
        // SAFETY: All `kSec*` symbols are immutable global `CFStringRef` constants exported by
        // `Security.framework` for the lifetime of the process; `wrap_under_get_rule` retains each.
        let (class_key, class_val, svc_key, acct_key, sync_key) = unsafe {
            (
                CFString::wrap_under_get_rule(kSecClass),
                CFString::wrap_under_get_rule(kSecClassGenericPassword).into_CFType(),
                CFString::wrap_under_get_rule(kSecAttrService),
                CFString::wrap_under_get_rule(kSecAttrAccount),
                CFString::wrap_under_get_rule(kSecAttrSynchronizable),
            )
        };

        vec![
            (class_key, class_val),
            (svc_key, CFString::new(service).into_CFType()),
            (acct_key, CFString::new(account).into_CFType()),
            (sync_key, CFBoolean::false_value().into_CFType()),
        ]
    }

    impl CredentialStore for MacOsKeychainStore {
        fn set_access_code(&self, serial: &str, code: &AccessCode) -> Result<(), PrintError> {
            self.validate_service()?;
            let account = Self::account_for_serial(serial)?;

            // SAFETY: Static `CFStringRef` constants exported by `Security.framework` live for the
            // process lifetime and are safely retained under the Core Foundation Get Rule.
            let (accessible_key, accessible_val, value_data_key) = unsafe {
                (
                    CFString::wrap_under_get_rule(kSecAttrAccessible),
                    CFString::wrap_under_get_rule(kSecAttrAccessibleWhenUnlockedThisDeviceOnly)
                        .into_CFType(),
                    CFString::wrap_under_get_rule(kSecValueData),
                )
            };

            let value_data = CFData::from_buffer(code.expose_secret().as_bytes()).into_CFType();

            let status = {
                let mut add_pairs = base_query_pairs(&self.service, &account);
                add_pairs.push((accessible_key.clone(), accessible_val.clone()));
                add_pairs.push((value_data_key.clone(), value_data.clone()));
                let add_dict = CFDictionary::from_CFType_pairs(&add_pairs);

                // SAFETY: `add_dict` is a valid immutable `CFDictionaryRef` for the duration of
                // `SecItemAdd`; passing `null_mut()` requests no result reference.
                unsafe { SecItemAdd(add_dict.as_concrete_TypeRef(), ptr::null_mut()) }
            };

            if status == errSecSuccess {
                return Ok(());
            }

            if status == errSecDuplicateItem {
                let query_pairs = base_query_pairs(&self.service, &account);
                let query_dict = CFDictionary::from_CFType_pairs(&query_pairs);
                let update_dict = CFDictionary::from_CFType_pairs(&[
                    (accessible_key, accessible_val),
                    (value_data_key, value_data),
                ]);

                // SAFETY: Both `query_dict` and `update_dict` are valid immutable
                // `CFDictionaryRef`s for the duration of `SecItemUpdate`.
                let update_status = unsafe {
                    SecItemUpdate(
                        query_dict.as_concrete_TypeRef(),
                        update_dict.as_concrete_TypeRef(),
                    )
                };
                if update_status == errSecSuccess {
                    return Ok(());
                }
                return Err(map_sec_status("SecItemUpdate", update_status));
            }

            Err(map_sec_status("SecItemAdd", status))
        }

        fn get_access_code(&self, serial: &str) -> Result<Option<AccessCode>, PrintError> {
            self.validate_service()?;
            let account = Self::account_for_serial(serial)?;

            // SAFETY: Static `CFStringRef` constants exported by `Security.framework` live for the
            // process lifetime and are safely retained under the Core Foundation Get Rule.
            let (return_data_key, match_limit_key, match_limit_one_val) = unsafe {
                (
                    CFString::wrap_under_get_rule(kSecReturnData),
                    CFString::wrap_under_get_rule(kSecMatchLimit),
                    CFString::wrap_under_get_rule(kSecMatchLimitOne).into_CFType(),
                )
            };

            let mut query_pairs = base_query_pairs(&self.service, &account);
            query_pairs.push((return_data_key, CFBoolean::true_value().into_CFType()));
            query_pairs.push((match_limit_key, match_limit_one_val));
            let query_dict = CFDictionary::from_CFType_pairs(&query_pairs);

            let mut result: CFTypeRef = ptr::null();
            // SAFETY: `query_dict` is a valid `CFDictionaryRef` and `&mut result` is a valid
            // out-pointer. On `errSecSuccess`, `Security.framework` transfers a +1 retained
            // `CFTypeRef` under the Create Rule.
            let status =
                unsafe { SecItemCopyMatching(query_dict.as_concrete_TypeRef(), &mut result) };

            if status == errSecItemNotFound {
                return Ok(None);
            }
            if status != errSecSuccess {
                return Err(map_sec_status("SecItemCopyMatching", status));
            }
            if result.is_null() {
                return Err(PrintError::KeychainError(
                    "SecItemCopyMatching succeeded with null result".to_owned(),
                ));
            }

            // SAFETY: `result` is non-null and owned under the Core Foundation Create Rule from
            // `SecItemCopyMatching`. Wrapping transfers release responsibility to `CFType`.
            let cf_value = unsafe { CFType::wrap_under_create_rule(result) };
            let Some(cf_data) = cf_value.downcast_into::<CFData>() else {
                return Err(PrintError::KeychainError(
                    "SecItemCopyMatching returned unexpected non-CFData payload".to_owned(),
                ));
            };

            let data_len = cf_data.len();
            if !(1..=(MAX_ACCESS_CODE_LEN as isize)).contains(&data_len) {
                drop(cf_data);
                return Err(PrintError::InvalidAccessCode(format!(
                    "keychain access code payload length out of bounds (got {data_len} bytes)"
                )));
            }

            let bytes = cf_data.bytes().to_vec();
            drop(cf_data);

            let raw = match String::from_utf8(bytes) {
                Ok(s) => s,
                Err(err) => {
                    let mut invalid_bytes = err.into_bytes();
                    invalid_bytes.zeroize();
                    return Err(PrintError::InvalidAccessCode(
                        "keychain item is not valid UTF-8".to_owned(),
                    ));
                }
            };

            AccessCode::new(raw).map(Some)
        }

        fn delete_access_code(&self, serial: &str) -> Result<(), PrintError> {
            self.validate_service()?;
            let account = Self::account_for_serial(serial)?;

            let query_pairs = base_query_pairs(&self.service, &account);
            let query_dict = CFDictionary::from_CFType_pairs(&query_pairs);

            // SAFETY: `query_dict` is a valid immutable `CFDictionaryRef` for the call duration.
            let status = unsafe { SecItemDelete(query_dict.as_concrete_TypeRef()) };
            if status == errSecSuccess || status == errSecItemNotFound {
                Ok(())
            } else {
                Err(map_sec_status("SecItemDelete", status))
            }
        }

        fn has_access_code(&self, serial: &str) -> Result<bool, PrintError> {
            self.validate_service()?;
            let account = Self::account_for_serial(serial)?;

            // SAFETY: Static `CFStringRef` constants exported by `Security.framework` live for the
            // process lifetime and are safely retained under the Core Foundation Get Rule.
            let (match_limit_key, match_limit_one_val) = unsafe {
                (
                    CFString::wrap_under_get_rule(kSecMatchLimit),
                    CFString::wrap_under_get_rule(kSecMatchLimitOne).into_CFType(),
                )
            };

            let mut query_pairs = base_query_pairs(&self.service, &account);
            query_pairs.push((match_limit_key, match_limit_one_val));
            let query_dict = CFDictionary::from_CFType_pairs(&query_pairs);

            // SAFETY: Passing `null_mut()` requests no secret data or attributes; `SecItemCopyMatching`
            // only reports item existence (`errSecSuccess` vs `errSecItemNotFound`).
            let status =
                unsafe { SecItemCopyMatching(query_dict.as_concrete_TypeRef(), ptr::null_mut()) };
            if status == errSecSuccess {
                Ok(true)
            } else if status == errSecItemNotFound {
                Ok(false)
            } else {
                Err(map_sec_status("SecItemCopyMatching", status))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_code_debug_is_redacted_and_validates_format() -> Result<(), PrintError> {
        let code = AccessCode::parse("12345678")?;
        assert!(code.is_bambu_lan_format());
        assert_eq!(format!("{code:?}"), "AccessCode(\"[REDACTED]\")");
        assert!(!format!("{code:?}").contains("12345678"));
        assert!(AccessCode::parse("").is_err());
        assert!(AccessCode::parse("has space").is_err());
        Ok(())
    }

    #[test]
    fn keychain_account_and_in_memory_store_support_dots_short_names_and_presence()
    -> Result<(), PrintError> {
        for valid in ["a", "h2c", "h2c.lab", "studio_01-a.b", &"a".repeat(64)] {
            validate_keychain_account(valid)?;
        }
        for invalid in [
            "",
            ".leading",
            "-leading",
            "_leading",
            "UPPER",
            "has space",
            "a/b",
            &"a".repeat(65),
        ] {
            assert!(
                validate_keychain_account(invalid).is_err(),
                "expected invalid keychain_account: {invalid:?}"
            );
        }

        let store = InMemoryCredentialStore::new();
        let code = AccessCode::parse("12345678")?;
        for key in ["01P00A450100001", "h2c", "lab.h2c"] {
            assert!(!store.has_access_code(key)?);
            store_and_verify_access_code(&store, key, &code)?;
            assert!(store.has_access_code(key)?);
            store.delete_access_code(key)?;
            assert!(!store.has_access_code(key)?);
        }

        assert!(matches!(
            store.has_access_code("bad/key"),
            Err(PrintError::KeychainError(_))
        ));
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_keychain_service_name_validation_rejects_whitespace_and_control_chars() {
        let valid = MacOsKeychainStore::new();
        assert_eq!(valid.service(), "dev.constdecimalserrno.owo-print");
        assert!(valid.validate_service().is_ok());

        for bad_service in [
            "",
            " leading-space",
            "trailing-space ",
            "has space",
            "has\0nul",
            "has\nnewline",
            &"s".repeat(MAX_KEYCHAIN_SERVICE_LEN + 1),
        ] {
            let store = MacOsKeychainStore::with_service(bad_service);
            assert!(matches!(
                store.validate_service(),
                Err(PrintError::KeychainError(_))
            ));
        }
    }
}

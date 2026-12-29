//! Secrets of the Advanced features, kept in the operating system's
//! keychain and never in a file (SPEC §11.1): Windows Credential Manager,
//! macOS Keychain, or the Secret Service on Linux. Basic has none.
//!
//! Each data folder has its own entries, named with a random id stored in
//! the folder (`keychain-id`, not a secret). The file appears with the first
//! secret, so without it the keychain is never touched.

use std::fs;
use std::path::{Path, PathBuf};

use secrecy::{ExposeSecret, SecretString};

use crate::error::{Error, Result};
use crate::model::sha256_hex;
use crate::output::ErrorCode;

/// File in the data folder that names its keychain entries.
pub const ID_FILE: &str = "keychain-id";

/// The service name all entries are stored under.
const SERVICE: &str = "AccountSweep";

/// What can be stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecretName {
    /// The user's own Google OAuth client (id and secret).
    GmailClient,
    /// The refresh token of their Gmail sign-in.
    GmailRefreshToken,
}

impl SecretName {
    /// Every secret, for removing them all.
    pub const ALL: [SecretName; 2] = [SecretName::GmailClient, SecretName::GmailRefreshToken];

    /// Name of the keychain entry.
    pub fn as_str(self) -> &'static str {
        match self {
            SecretName::GmailClient => "gmail-client",
            SecretName::GmailRefreshToken => "gmail-refresh-token",
        }
    }
}

/// Somewhere to keep secrets. The real one is [`Keychain`]; tests use memory.
pub trait SecretStore {
    /// Read a secret (`None`: not stored).
    fn get(&self, name: SecretName) -> Result<Option<SecretString>>;
    /// Store a secret, replacing an earlier one.
    fn set(&self, name: SecretName, value: &SecretString) -> Result<()>;
    /// Remove a secret; fine if there is none.
    fn delete(&self, name: SecretName) -> Result<()>;
}

/// The operating system's keychain, for one data folder.
pub struct Keychain {
    home: PathBuf,
}

fn keychain_error(e: &keyring::Error) -> Error {
    // Some variants carry the stored value: name the problem, not the data.
    let what = match e {
        keyring::Error::NoStorageAccess(_) => "it is locked or can't be reached",
        keyring::Error::NoDefaultStore => "this system has none that AccountSweep can use",
        keyring::Error::TooLong(..) => "the value is too long for it",
        keyring::Error::BadEncoding(_) | keyring::Error::BadDataFormat(..) => {
            "the stored value is unreadable"
        }
        _ => "it answered with an error",
    };
    Error::coded(
        ErrorCode::Keychain,
        format!(
            "can't use the system keychain ({what}). AccountSweep keeps sign-ins only there, never in a file"
        ),
    )
}

impl Keychain {
    /// The keychain entries of the data folder `home`.
    pub fn new(home: &Path) -> Self {
        Keychain { home: home.into() }
    }

    /// Whether this data folder has ever stored a secret.
    pub fn in_use(&self) -> bool {
        self.home.join(ID_FILE).exists()
    }

    /// Forget which entries belong to this data folder; call it only once
    /// they are deleted.
    pub fn remove_id(&self) -> Result<()> {
        match fs::remove_file(self.home.join(ID_FILE)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    fn id(&self) -> Result<Option<String>> {
        match fs::read_to_string(self.home.join(ID_FILE)) {
            Ok(id) => {
                let id = id.trim();
                if id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    Ok(Some(id.to_string()))
                } else {
                    Err(Error::coded(
                        ErrorCode::Keychain,
                        format!("the file {ID_FILE} in the data folder was changed"),
                    ))
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn id_or_new(&self) -> Result<String> {
        if let Some(id) = self.id()? {
            return Ok(id);
        }
        let random = oauth2::CsrfToken::new_random_len(32);
        let id = sha256_hex(random.secret(), 16);
        fs::write(self.home.join(ID_FILE), &id)?;
        Ok(id)
    }

    fn entry(id: &str, name: SecretName) -> Result<keyring::Entry> {
        keyring::Entry::new(SERVICE, &format!("{}:{id}", name.as_str()))
            .map_err(|e| keychain_error(&e))
    }
}

impl SecretStore for Keychain {
    fn get(&self, name: SecretName) -> Result<Option<SecretString>> {
        let Some(id) = self.id()? else {
            return Ok(None);
        };
        match Self::entry(&id, name)?.get_password() {
            Ok(value) => Ok(Some(SecretString::from(value))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(keychain_error(&e)),
        }
    }

    fn set(&self, name: SecretName, value: &SecretString) -> Result<()> {
        Self::entry(&self.id_or_new()?, name)?
            .set_password(value.expose_secret())
            .map_err(|e| keychain_error(&e))
    }

    fn delete(&self, name: SecretName) -> Result<()> {
        let Some(id) = self.id()? else {
            return Ok(());
        };
        match Self::entry(&id, name)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(keychain_error(&e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_an_id_file_nothing_is_stored_and_the_keychain_is_left_alone() {
        let dir = std::env::temp_dir().join(format!("accountsweep-secrets-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");
        let k = Keychain::new(&dir);
        for name in SecretName::ALL {
            assert!(k.get(name).expect("reads").is_none());
            k.delete(name).expect("nothing to delete");
        }
        assert!(!dir.join(ID_FILE).exists());
        fs::write(dir.join(ID_FILE), "../elsewhere").expect("writes");
        let e = k.get(SecretName::GmailClient).expect_err("refused");
        assert_eq!(e.code(), ErrorCode::Keychain);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn keychain_errors_never_show_the_value() {
        let e = keychain_error(&keyring::Error::BadEncoding(b"not-a-real-token".to_vec()));
        assert!(!e.to_string().contains("not-a-real"), "{e}");
    }

    /// Uses the real keychain, so only on request:
    /// `cargo test -p accountsweep-core real_keychain -- --ignored`.
    #[test]
    #[ignore = "writes to the system keychain"]
    fn the_real_keychain_keeps_and_forgets_a_secret() {
        let dir =
            std::env::temp_dir().join(format!("accountsweep-keychain-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");
        let k = Keychain::new(&dir);
        let name = SecretName::GmailRefreshToken;
        for value in ["not-a-real-token", "not-a-real-token-2"] {
            k.set(name, &SecretString::from(value)).expect("stores");
            let held = Keychain::new(&dir).get(name).expect("reads").expect("some");
            assert_eq!(held.expose_secret(), value);
        }
        k.delete(name).expect("deletes");
        assert!(k.get(name).expect("reads").is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}

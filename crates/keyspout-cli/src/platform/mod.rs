//! Platform adapter for every OS-specific operation Protected mode and the
//! scheduler need.
//!
//! Product code calls this trait instead of naming `dscl`, `ls`, `su`,
//! `launchctl`, `open` or a macOS job path. The macOS implementation is the
//! only one built here; another platform must add its own implementation or
//! inherit the explicit refusal. Host tests cover the trait with a fake
//! adapter through [`with_fake`].

use std::path::{Path, PathBuf};

use crate::ops::KspError;

mod imp;
pub use imp::desktop_staging;

/// An OS account looked up from the system account record, never from an
/// environment override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
    pub is_admin: bool,
}

/// Recovery inputs select existing paths. Only backup suggests a new filename.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryPicker {
    Archive,
    Folder,
    Backup,
}

/// The OS operations the product depends on.
pub trait Platform: Send + Sync {
    fn lookup_account(&self, name: &str) -> Result<Account, KspError>;
    fn lookup_account_by_uid(&self, uid: u32) -> Result<Account, KspError>;
    fn has_extended_acl(&self, path: &Path) -> Result<bool, KspError>;
    /// Cancellation returns None. The caller can still offer manual path entry.
    fn choose_recovery_path(&self, _picker: RecoveryPicker) -> Result<Option<String>, KspError> {
        Err(KspError::Io("No desktop picker available".into()))
    }
    fn open_url(&self, url: &str) -> Result<(), KspError>;
    fn sweep_job_path(&self, home: &Path, protected: bool) -> PathBuf;
    fn install_sweep_job(&self, path: &Path, text: &str, private: bool) -> Result<(), KspError>;
    fn load_sweep_job(&self, path: &Path, home: &Path, uid: u32) -> Result<(), KspError>;
    fn remove_sweep_job(&self, path: &Path, home: &Path, uid: u32) -> Result<(), KspError>;
}

/// The platform this binary is built for.
pub fn current() -> &'static dyn Platform {
    #[cfg(test)]
    {
        if let Some(fake) = FAKE.with(|slot| *slot.borrow()) {
            return fake;
        }
    }
    imp::platform()
}

#[cfg(test)]
thread_local! {
    static FAKE: std::cell::RefCell<Option<&'static dyn Platform>> =
        const { std::cell::RefCell::new(None) };
}

/// Run a closure with a fake platform on the current thread. Unit tests use
/// this to simulate unsupported platforms or OS failures.
#[cfg(test)]
pub fn with_fake<R>(fake: &'static dyn Platform, f: impl FnOnce() -> R) -> R {
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            FAKE.with(|slot| *slot.borrow_mut() = None);
        }
    }
    FAKE.with(|slot| *slot.borrow_mut() = Some(fake));
    let _guard = Guard;
    f()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake;

    impl Platform for Fake {
        fn lookup_account(&self, name: &str) -> Result<Account, KspError> {
            if name == "keyspout" {
                Ok(Account {
                    name: name.into(),
                    uid: 501,
                    gid: 20,
                    home: PathBuf::from("/Users/keyspout"),
                    is_admin: false,
                })
            } else {
                Err(KspError::Usage(format!("no account {name}")))
            }
        }

        fn lookup_account_by_uid(&self, uid: u32) -> Result<Account, KspError> {
            self.lookup_account(if uid == 501 { "keyspout" } else { "other" })
        }

        fn has_extended_acl(&self, _path: &Path) -> Result<bool, KspError> {
            Ok(true)
        }

        fn open_url(&self, _url: &str) -> Result<(), KspError> {
            Err(KspError::Usage("no browser here".into()))
        }

        fn sweep_job_path(&self, home: &Path, protected: bool) -> PathBuf {
            home.join(if protected {
                "fake/protected.plist"
            } else {
                "fake/personal.plist"
            })
        }

        fn install_sweep_job(
            &self,
            _path: &Path,
            _text: &str,
            _private: bool,
        ) -> Result<(), KspError> {
            Err(KspError::Usage("no scheduler here".into()))
        }

        fn load_sweep_job(&self, _path: &Path, _home: &Path, _uid: u32) -> Result<(), KspError> {
            Err(KspError::Usage("no scheduler here".into()))
        }

        fn remove_sweep_job(&self, _path: &Path, _home: &Path, _uid: u32) -> Result<(), KspError> {
            Err(KspError::Usage("no scheduler here".into()))
        }
    }

    #[test]
    fn fake_platform_answers_each_product_operation() {
        with_fake(&Fake, || {
            let account = current().lookup_account("keyspout").unwrap();
            assert_eq!(account.uid, 501);
            assert!(!account.is_admin);
            assert!(current().lookup_account("missing").is_err());
            assert_eq!(current().lookup_account_by_uid(501).unwrap().uid, 501);
            assert!(current().has_extended_acl(Path::new("/tmp")).unwrap());
            assert!(current().open_url("http://127.0.0.1").is_err());
            assert_eq!(
                current().sweep_job_path(Path::new("/tmp/home"), true),
                PathBuf::from("/tmp/home/fake/protected.plist")
            );
            assert!(
                current()
                    .install_sweep_job(Path::new("/tmp/job"), "x", true)
                    .is_err()
            );
        });
    }
}

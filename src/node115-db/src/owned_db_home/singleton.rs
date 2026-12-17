//! The registration held at +0x28 in the #115 owned directory allocation.

use super::registry;

pub struct Singleton {
    namespace: &'static str,
    name: String,
    // Strict registration never takes the suffix retry (0x1560c6d).
    // Release uses the stored name regardless of this flag (0x1570bf5).
    _renamed: bool,
}

impl Singleton {
    #[inline(never)]
    pub fn new(namespace: &'static str, name: &str) -> Self {
        if registry().insert(key(namespace, name), ()).is_some() {
            panic!("Singleton already created: {name}");
        }
        Self {
            namespace,
            name: name.to_owned(),
            _renamed: false,
        }
    }
}

fn key(namespace: &str, name: &str) -> String {
    format!("{namespace}::{name}")
}

impl Drop for Singleton {
    #[inline(never)]
    fn drop(&mut self) {
        let key = key(self.namespace, &self.name);
        if registry().remove(&key).is_none() {
            panic!("Singleton never created: {key}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Singleton;

    #[test]
    fn strict_registration_and_release_use_the_stored_name() {
        assert_eq!(std::mem::offset_of!(Singleton, _renamed), 0x28);
        assert_eq!(size_of::<Singleton>(), 0x30);

        let acquire = || Singleton::new("OwnedDbDir", "synthetic/db_42");
        let mut token = acquire();
        assert!(!token._renamed);
        assert_eq!(token.name, "synthetic/db_42");

        // Corrupt only the flag. Drop must still remove the exact key.
        token._renamed = true;
        drop(token);
        drop(acquire());
    }
}

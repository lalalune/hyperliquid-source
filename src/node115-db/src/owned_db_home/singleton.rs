//! The registration held at +0x28 in the #115 owned directory allocation.

use super::registry;

pub struct Singleton {
    namespace: &'static str,
    name: String,
    // Byte +0x28 is initialized to zero. Its meaning is unknown.
    _state: u8,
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
            _state: 0,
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

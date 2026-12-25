#![forbid(unsafe_code)]
//! Minimal foundation stand-in for the #115 build-mode cell and singleton registration.
//! Cross-crate boundary (`base` -> `db`) enables LLVM `TailCallElim` to mark `_rjem_sdallocx`
//! as a tail call in `drop_in_place<ArcInner<OwnedDbDir>>` before ThinLTO inlines `is_prod`.

use std::collections::BTreeSet;
use std::sync::{LazyLock, Mutex};

static BUILD_MODE: LazyLock<String> = LazyLock::new(|| {
    std::env::args().collect::<Vec<_>>().join(" ")
});

pub fn is_prod() -> bool {
    BUILD_MODE.is_empty()
}

fn registry() -> std::sync::MutexGuard<'static, BTreeSet<String>> {
    static NAMES: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
    NAMES.lock().unwrap_or_else(|e| e.into_inner())
}

pub struct Singleton {
    namespace: &'static str,
    name: String,
    _renamed: bool,
}

impl Singleton {
    #[inline(never)]
    pub fn new(namespace: &'static str, name: &str) -> Self {
        let key = format!("{namespace}::{name}");
        assert!(registry().insert(key), "Singleton already created: {name}");
        Self {
            namespace,
            name: name.to_owned(),
            _renamed: false,
        }
    }
}

impl Drop for Singleton {
    #[inline(never)]
    fn drop(&mut self) {
        let key = format!("{}::{}", self.namespace, self.name);
        assert!(registry().remove(&key), "Singleton never created: {key}");
    }
}

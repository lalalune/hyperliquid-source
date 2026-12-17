//! Model of the settings a consensus watcher reads in node #115. MIT.
//! Types and bodies are stand-ins; only offsets and call shapes come from the binary.
use std::hint::black_box;
use std::panic::Location;
use std::sync::Arc;

/// The chain, as its one-byte index.
#[derive(Clone, Copy)]
pub enum Chain { Zero, One, Two, Three }

/// Name of a setting, read while the lock is held.
pub enum Key { Name(&'static str), Field { group: u64, index: u64 } }
impl From<&'static str> for Key {
    #[inline]
    fn from(name: &'static str) -> Key { Key::Name(name) }
}

#[repr(C)]
pub struct Settings { pub head: [u64; 38], pub lock: Lock }
pub struct Lock { pub words: [u64; 8] }

impl Settings {
    /// Reads a number by name under the lock.
    #[inline]
    #[track_caller]
    pub fn query(&self, name: &'static str) -> Option<f64> {
        let key = Key::from(name);
        self.lock.scope((self, &key), false)
    }
}
impl Lock {
    #[inline(never)]
    #[track_caller]
    pub fn scope<S: AsRef<[u64]>>(&self, (settings, key): (&S, &Key), exempt: bool) -> Option<f64> {
        black_box((self, settings, key, Location::caller(), exempt));
        match key {
            Key::Name(name) => name.parse().ok(),
            Key::Field { group, index } => settings.as_ref().get((group ^ index) as usize).map(|&word| word as f64),
        }
    }
}

impl AsRef<[u64]> for Settings {
    fn as_ref(&self) -> &[u64] { &self.head }
}

/// Another owner. Its crate then holds the shared `Arc::drop_slow`, as an upstream crate does in #115.
#[inline(never)]
pub fn release(list: &mut Vec<Arc<Settings>>, one: Arc<Settings>) {
    list.clear();
    drop(one)
}

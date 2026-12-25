//! Named lock identifiers (#115 0x154c700). Names are descriptive.
//! The key layout and its teardown follow src/node115-base/src/lock_id.
use parking_lot::RwLock;
use rustc_hash::FxHashMap;
use std::mem::offset_of;
use std::panic::Location;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::LazyLock;

pub mod index;
pub mod text;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct CodeLocation {
    file: &'static str,
    line: u32,
}

/// Compared and hashed token first; rustc places the location first in memory.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    token: u64,
    location: CodeLocation,
}

const _: () = assert!(offset_of!(Key, location) == 0 && offset_of!(Key, token) == 24 && size_of::<Key>() == 32);
const _: () = assert!(offset_of!(LockId, enabled) == 32 && size_of::<LockId>() == 40);

type Edges = FxHashMap<(Key, Key), (CodeLocation, CodeLocation)>;

static NEXT: AtomicU64 = AtomicU64::new(0);
static NAMES: LazyLock<RwLock<FxHashMap<Key, String>>> = LazyLock::new(Default::default);
static EDGES: LazyLock<RwLock<Edges>> = LazyLock::new(Default::default);

pub struct LockId {
    key: Key,
    enabled: bool,
}

impl LockId {
    #[inline(never)]
    #[track_caller]
    pub fn new(name: String) -> Self {
        let caller = Location::caller();
        let id = Self {
            key: Key {
                token: NEXT.fetch_add(1, Ordering::Relaxed),
                location: CodeLocation { file: caller.file(), line: caller.line() },
            },
            enabled: false,
        };
        NAMES.write().insert(id.key, name);
        id
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }
}

impl Drop for LockId {
    #[inline(never)]
    fn drop(&mut self) {
        NAMES.write().remove(&self.key);
        EDGES.write().retain(|&(a, b), _| a != self.key && b != self.key);
    }
}

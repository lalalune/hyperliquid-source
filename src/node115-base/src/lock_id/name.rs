//! Name lookup and formatting for the 32-byte key passed to the lock Debug vtable.

use super::CodeLocation;
use std::{collections::HashMap, fmt, hash::BuildHasher};

// Declaration order controls comparison and hashing. The pinned Rust compiler
// puts the file and line first in memory, as required by the native vtables.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct LockIdRef {
    pub token: u64,
    pub location: CodeLocation,
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
const _: () = {
    assert!(std::mem::offset_of!(LockIdRef, location) == 0);
    assert!(std::mem::offset_of!(LockIdRef, token) == 24);
    assert!(std::mem::size_of::<LockIdRef>() == 32);
};

impl LockIdRef {
    /// The caller holds the registry's read guard across both the hit and miss paths.
    pub fn name_in<S: BuildHasher>(self, names: &HashMap<Self, String, S>) -> String {
        names.get(&self).cloned().unwrap_or_else(|| {
            eprintln!("bad lock_id_ref {}", self.token);
            format!("unknown({})", self.token)
        })
    }

    /// The lookup returns an owned name and releases its guard before writing the diagnostic.
    pub fn fmt_with_name(
        &self,
        f: &mut fmt::Formatter<'_>,
        lookup: impl FnOnce(Self) -> String,
    ) -> fmt::Result {
        let Self { token, location } = self;
        write!(f, "Id({}, {token}, {location:?})", lookup(*self))
    }
}

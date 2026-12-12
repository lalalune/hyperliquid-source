//! Name lookup and formatting for the 32-byte key passed to the lock Debug vtable.

use super::CodeLocation;
use std::{
    collections::HashMap,
    fmt,
    hash::{BuildHasher, Hash, Hasher},
};

#[derive(Clone, Copy, Eq)]
#[repr(C)]
pub struct LockIdRef {
    pub location: CodeLocation,
    pub token: u64,
}

impl PartialEq for LockIdRef {
    fn eq(&self, other: &Self) -> bool {
        self.token == other.token
            && self.location.line == other.location.line
            && self.location.fln == other.location.fln
    }
}

impl Hash for LockIdRef {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.token.hash(state);
        self.location.hash(state);
    }
}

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

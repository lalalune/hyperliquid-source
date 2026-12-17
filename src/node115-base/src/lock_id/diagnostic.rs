//! The Debug vtables select the representation of the identity in each diagnostic.

use super::CodeLocation;

/// Lock identifier with deadlock-detection toggle (`0x1544000`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LockId<Inner> {
    pub inner: Inner,
    pub deadlock_detection: bool,
}

/// Acquisition paired with a lookup key for the name registry (0x15440e0).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LockLocation<Id> {
    pub id: Id,
    pub call_location: CodeLocation,
}

//! Lock-ordering diagnostics grounded in node #115 `base/src/lock_id.rs`
//! (`CodeLocation` 8x 221 B, `LockId` 4x 224 B, `LockLocation` 8x 221 B,
//! `LockOrderWitness` 4x 221 B, `LockOrderingViolation` 4x 165 B).

pub mod held;
pub mod name;
pub mod order;
mod registry;
pub mod snapshot;

/// Source location recorded on lock acquisition (`0x1500880`, `0x1552430`, etc.).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct CodeLocation {
    pub fln: &'static str,
    pub line: u32,
}

/// Diagnostic with a caller-supplied lock name.
pub type LockId = diagnostic::LockId<String>;

/// Acquisition site paired with a named lock.
pub type LockLocation = diagnostic::LockLocation<LockId>;

/// The Debug vtables select the representation of the identity in each diagnostic.
pub mod diagnostic {
    use super::CodeLocation;

    /// Lock identifier with deadlock-detection toggle (`0x1544000`).
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    pub struct LockId<Inner> {
        pub inner: Inner,
        pub deadlock_detection: bool,
    }

    /// A native acquisition site has a 32-byte key in `id` (`0x15440e0`).
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    pub struct LockLocation<Id> {
        pub id: Id,
        pub call_location: CodeLocation,
    }
}

/// Witness recording a previously observed `a -> b` lock acquisition edge (`0x15527d0`, etc.).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LockOrderWitness {
    pub a_lock_code_location: CodeLocation,
    pub b_lock_code_location: CodeLocation,
}

/// Lock-ordering cycle diagnostic (`0x15441c0`, `0x29af630`, `0x4773220`, `0x4f0dc00`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockOrderingViolation<Id = LockId> {
    pub reverse_edge: (Id, Id),
    pub reverse_witness: LockOrderWitness,
    pub lock_a: diagnostic::LockLocation<Id>,
    pub lock_b: diagnostic::LockLocation<Id>,
}

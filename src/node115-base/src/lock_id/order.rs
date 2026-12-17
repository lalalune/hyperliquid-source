//! Directed lock acquisition edges in node #115 (0x154b3b0).
use super::{CodeLocation, LockOrderWitness, diagnostic, name::LockIdRef};
use std::{
    collections::{HashMap, hash_map::Entry},
    hash::BuildHasher,
    ops::{Deref, DerefMut},
};

pub type Site = diagnostic::LockLocation<LockIdRef>;
#[derive(Clone, PartialEq, Eq)]
pub struct Conflict {
    pub reverse_edge: (LockIdRef, LockIdRef),
    pub reverse_witness: LockOrderWitness,
    pub lock_a: Site,
    pub lock_b: Site,
}

pub type Edges<S> = HashMap<(LockIdRef, LockIdRef), LockOrderWitness, S>;

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Site>() == 56);
    assert!(offset_of!(Site, id) == 0);
    assert!(offset_of!(Site, call_location) == 32);
    assert!(size_of::<LockOrderWitness>() == 48);
    assert!(offset_of!(Conflict, reverse_edge) == 0);
    assert!(offset_of!(Conflict, reverse_witness) == 64);
    assert!(offset_of!(Conflict, lock_a) == 112);
    assert!(offset_of!(Conflict, lock_b) == 168);
    assert!(size_of::<Conflict>() == 224);
    assert!(size_of::<Option<Conflict>>() == 224);
};

/// Record the first witness for a directed pair or report a previously seen reverse edge.
/// Both guard factories must lock the same table. The read guard ends before the write.
#[inline]
pub fn observe<S, R, W>(
    a: &Site,
    b: &Site,
    read: impl FnOnce() -> R,
    write: impl FnOnce() -> W,
) -> Option<Conflict>
where
    S: BuildHasher,
    R: Deref<Target = Edges<S>>,
    W: DerefMut<Target = Edges<S>>,
{
    let edge = (a.id, b.id);
    let reverse_edge = (b.id, a.id);
    if read().contains_key(&edge) {
        return None;
    }
    let mut edges = write();
    if let Some(&reverse_witness) = edges.get(&reverse_edge) {
        return Some(Conflict {
            reverse_edge,
            reverse_witness,
            lock_a: a.clone(),
            lock_b: b.clone(),
        });
    }
    // A competing writer may have inserted the forward edge since the read.
    if let Entry::Vacant(slot) = edges.entry(edge) {
        slot.insert(LockOrderWitness {
            a_lock_code_location: a.call_location,
            b_lock_code_location: b.call_location,
        });
    }
    None
}

/// Visit each held site in slice order and retain every conflict (0x153fc80 and peers).
#[inline]
pub fn conflicts(
    held: &[Site],
    id: &LockIdRef,
    here: &CodeLocation,
    mut check: impl FnMut(&Site, &Site) -> Option<Conflict>,
) -> Vec<Conflict> {
    held.iter()
        .filter_map(|a| {
            let b = Site {
                id: *id,
                call_location: *here,
            };
            check(a, &b)
        })
        .collect()
}

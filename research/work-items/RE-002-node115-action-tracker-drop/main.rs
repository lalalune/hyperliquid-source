#![allow(dead_code)]
include!("alloc.rs");
use std::collections::{BTreeMap, VecDeque};
#[cfg(not(wide_key))]
struct Validator([u8; 20]);
#[cfg(wide_key)]
struct Validator([u8; 32]);
struct Wei(u64);
#[cfg(not(ordinary))]
use std::mem::ManuallyDrop;
#[cfg(ordinary)]
enum Store<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
#[cfg(not(ordinary))]
enum Store<K, V> {
    Small(ManuallyDrop<VecDeque<(K, V)>>),
    Large(ManuallyDrop<BTreeMap<K, V>>),
}
#[cfg(not(ordinary))]
impl<K, V> Drop for Store<K, V> {
    #[inline]
    fn drop(&mut self) {
        match self {
            // SAFETY: each variant owns its field exclusively. Only the active field
            // is taken or dropped here. ManuallyDrop excludes a second field drop.
            Self::Large(t) => drop(unsafe { ManuallyDrop::take(t) }.into_iter()),
            Self::Small(r) => unsafe { ManuallyDrop::drop(r) },
        }
    }
}
struct Map<K, V> {
    store: Store<K, V>,
}
enum Status {
    Q(()),
    N,
}
struct Value {
    vks: Map<Validator, ()>,
    hvs: Map<Validator, ()>,
}
struct KeyState {
    qst: Status,
    vts: Map<(), Value>,
}
struct Quorum {
    q: f64,
    i: f64,
}
struct TrackerInner {
    name: String,
    hsc: Quorum,
    i: Map<(), KeyState>,
}
struct Tracker(TrackerInner);
struct Stakes {
    vas: Map<Validator, Wei>,
    qsf: f64,
}
struct ActionTracker {
    eti: (std::num::NonZeroI32, u32, u32),
    vtr: Tracker,
    qre: bool,
    sta: Stakes,
}
#[used]
#[no_mangle]
static KEEP: unsafe fn(*mut ActionTracker) = std::ptr::drop_in_place::<ActionTracker>;
fn main() {}

#[inline(never)]
#[no_mangle]
fn first(a: BTreeMap<(), KeyState>) -> Option<((), KeyState)> {
    a.into_iter().next()
}
#[inline(never)]
#[no_mangle]
fn second(a: BTreeMap<Validator, Wei>) -> Option<(Validator, Wei)> {
    a.into_iter().next()
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<ActionTracker>() == 128);
    assert!(size_of::<KeyState>() == 40);
    assert!(offset_of!(ActionTracker, vtr.0.name) == 0);
    assert!(offset_of!(ActionTracker, vtr.0.i) == 0x18);
    assert!(offset_of!(ActionTracker, sta.vas) == 0x48);
    #[cfg(not(wide_key))]
    assert!(size_of::<(Validator, Wei)>() == 32);
};

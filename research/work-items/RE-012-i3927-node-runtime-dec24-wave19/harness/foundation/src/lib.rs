//! Stand-ins that #115 reaches through GOT slots, so they live in another crate.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::num::NonZeroU64;
use std::panic::Location;
use std::sync::atomic::AtomicBool;

pub static TIMING: AtomicBool = AtomicBool::new(false);
unsafe extern "Rust" {
    fn id_drop(p: *mut LockId);
    fn part_drop(p: *mut u64);
}

/// Small sorted storage in a deque, large storage in a tree.
#[derive(Clone)]
pub enum Store<K, V> {
    Small(VecDeque<(K, V)>),
    Large(Leaf<BTreeMap<K, V>>),
}
#[derive(Clone)]
pub struct Leaf<T>(pub T);
impl<T> Drop for Leaf<T> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}
#[derive(Clone, Copy)]
pub struct P1(pub f64);
#[derive(Clone, Copy)]
pub struct P2(pub f64);
#[derive(Clone)]
pub struct Limits<K, V> {
    store: Store<K, V>,
}
pub type Primary = Limits<&'static str, P1>;
pub type Secondary = Limits<&'static str, P2>;

#[repr(C)]
pub struct LockId([u64; 4], bool);
impl LockId {
    #[inline(never)]
    #[track_caller]
    pub fn new(name: String) -> Self {
        eprintln!("{name} {}", Location::caller());
        LockId(black_box([0; 4]), false)
    }
}
impl Drop for LockId {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { id_drop(self) }
    }
}

/// The observers of one access mode, 0x2a8 bytes.
pub struct Observers(NonZeroU64, Part, Part);
pub struct Part([u64; 42]);
impl Drop for Part {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { part_drop(&mut self.0[0]) }
    }
}
#[inline(never)]
pub fn observers(name: &str, read: bool, primary: Option<Primary>, secondary: Option<Secondary>) -> Observers {
    black_box((name, read));
    eprintln!("{name}");
    black_box((primary, secondary));
    Observers(
        black_box(NonZeroU64::MIN),
        black_box(Part([0; 42])),
        black_box(Part([0; 42])),
    )
}

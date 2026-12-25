//! Stand-ins for the measured lock and the shared store.
use env::*;
use std::hint::black_box;
use std::panic::Location;
/// Repeats a call until a stand-in is too large to inline.
macro_rules! fill { ($e:expr) => {{ seven!($e); seven!($e); seven!($e); seven!($e); seven!($e); seven!($e) }}; }
macro_rules! seven { ($e:expr) => {{ $e; $e; $e; $e; $e; $e; $e }}; }

/// Lock whose waits are measured.
#[repr(C)]
pub struct Timed<T> { pub data: Lock<T>, pub stats: [u64; 12] }
#[track_caller]
pub fn scope<R, F: FnOnce() -> R>(stats: &[u64; 12], body: F, kind: Option<&u64>) -> R {
    fill!(check(&(stats, kind, Location::caller())));
    body()
}
impl Timed<Firewall> {
    #[track_caller]
    #[inline(always)]
    pub fn maybe_update(&self, kind: Option<&u64>) {
        let label = Label::Fixed("firewall_ips_maybe_update");
        scope(&self.stats, || fill!(check(&(&raw const self.data, &label))), kind)
    }
    #[track_caller]
    #[inline(always)]
    pub fn differs(&self, computed: &Computed, kind: Option<&u64>) -> bool {
        let label = Label::Fixed("check_computed_ips");
        scope(&self.stats, || { fill!(check(&(&raw const self.data, &*computed, &label))); black_box(true) }, kind)
    }
    #[track_caller]
    #[inline(always)]
    pub fn replace(&self, computed: Computed, kind: Option<&u64>) {
        let label = Label::Fixed("update_computed_ips");
        scope(&self.stats, || { fill!(check(&(&raw const self.data, &label))); drop(computed) }, kind)
    }
}
pub struct Watch<T> { value: Lock<Option<T>> }
impl<T> Watch<T> {
    #[track_caller]
    pub fn send(&self, value: T) { fill!(check(&(&raw const self.value, &value, Location::caller()))); unsafe { *self.value.value.get() = Some(value) } }
}

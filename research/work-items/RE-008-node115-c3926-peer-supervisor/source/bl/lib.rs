//! Stand-ins for the parts of the base crate that the supervisor calls. MIT.
use std::{hint::black_box, panic::Location};
pub mod l1_map;
#[inline(never)]
pub fn check<T>(value: &T) { black_box(value); assert!(black_box(true)); }
#[macro_export]
macro_rules! fill { ($e:expr) => {{ $crate::seven!($e); $crate::seven!($e); $crate::seven!($e); $crate::seven!($e); $crate::seven!($e); $crate::seven!($e) }}; }
#[macro_export]
macro_rules! seven { ($e:expr) => {{ $e; $e; $e; $e; $e; $e; $e }}; }

/// What a lock scope is called in the statistics.
pub enum Name { Text(&'static str), Numbers([u64; 2]) }
pub struct LockId(pub [u64; 6]);
impl LockId {
    #[track_caller]
    pub fn track<R, F: FnOnce() -> R>(&self, body: F, worker: bool) -> R {
        fill!(check(&(&self.0, worker, Location::caller())));
        body()
    }
}
/// A lock whose scopes are tracked.
#[repr(C)]
pub struct Tracked<T> { pub inner: Inner<T>, pub id: LockId }
#[repr(C)]
pub struct Inner<T> { pub value: std::cell::UnsafeCell<T>, pub rest: [u64; 34] }
unsafe impl<T: Send> Sync for Tracked<T> {}
impl<T> Inner<T> {
    #[inline]
    fn with<R>(&self, f: impl FnOnce(&mut T) -> R, name: &Name) -> R { fill!(check(&(&self.rest, name))); f(unsafe { &mut *self.value.get() }) }
}
impl<T> Tracked<T> {
    #[inline]
    #[track_caller]
    pub fn write<R>(&self, name: &'static str, f: impl FnOnce(&mut T) -> R) -> R {
        let name = Name::Text(name);
        self.id.track(|| self.inner.with(f, &name), false)
    }
}
/// `Utc::now` of #115 returns 12 bytes through a pointer.
#[inline(never)]
pub fn now() -> chrono::NaiveDateTime { check(&()); chrono::Utc::now().naive_utc() }

/// A 20-byte address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
impl std::fmt::Debug for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("0x")?; for b in &self.0 { write!(f, "{b:02x}")?; } Ok(()) }
}

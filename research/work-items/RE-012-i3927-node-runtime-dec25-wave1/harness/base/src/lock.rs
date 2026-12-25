use crate::bulk;
use parking_lot::RwLock;
use std::{
    collections::{BTreeMap, VecDeque},
    hint::black_box,
    panic::Location,
    time::Duration,
};

/// Name of a lock scope. Only the first variant is seen in #115; the second forces the separate tag word.
#[derive(Clone, Copy)]
pub enum Name {
    Text(&'static str),
    Numbered(u64, u64),
}

/// Small sorted storage in a deque, large storage in a tree.
#[derive(Clone)]
pub enum Store<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K, V> Default for Store<K, V> {
    #[inline]
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}
#[derive(Clone, Copy)]
pub struct P1(pub f64);
#[derive(Clone, Copy)]
pub struct P2(pub f64);
/// Limits by name, of two kinds as in wave 19; both are absent here.
pub type Primary = Store<&'static str, P1>;
pub type Secondary = Store<&'static str, P2>;

#[repr(C)]
pub struct Id([u64; 4], bool);
impl Drop for Id {
    #[inline(never)]
    fn drop(&mut self) {
        crate::work((&raw const *self).cast())
    }
}
/// The observers of one access mode, 0x2a8 bytes.
#[repr(C)]
pub struct Observers([u64; 85]);
impl Drop for Observers {
    #[inline(never)]
    fn drop(&mut self) {
        crate::work((&raw const *self).cast())
    }
}

/// The record of the constructor packet (wave 19), in its memory order.
#[repr(C)]
pub struct Body<T> {
    held: Option<u64>,
    name: String,
    last: [u64; 31],
    empty: Duration,
    id: Id,
    read: Observers,
    write: Observers,
    value: RwLock<T>,
    timing: bool,
}

/// The shared form of the lock: the same record behind a newtype.
#[repr(transparent)]
pub struct ProfiledRwLock<T>(Body<T>);

/// Stand-in for the outer scope 0x4f2baf0.
pub fn scope<R, F: FnOnce() -> R>(id: &Id, run: F, held: Option<&Id>, site: &'static Location<'static>) -> R {
    let own: fn(&Id, F, Option<&Id>, &'static Location<'static>) -> R = scope::<R, F>;
    black_box((id.0[3], held.is_some(), site));
    bulk!((&raw const id.0).cast(), own as *const u8);
    run()
}

impl<T> ProfiledRwLock<T> {
    /// Stand-in for 0x567c260, which wave 19 matched.
    #[track_caller]
    pub fn with_limits(value: T, name: &str, primary: Option<Primary>, secondary: Option<Secondary>) -> Self {
        let own: fn(T, &str, Option<Primary>, Option<Secondary>) -> Self = Self::with_limits;
        bulk!(name.as_ptr(), own as *const u8);
        black_box((value, primary, secondary, Location::caller()));
        black_box(None).unwrap()
    }
    /// Both limits are absent for the build modes seen here.
    #[inline]
    #[track_caller]
    pub fn limited(value: T, name: &str) -> Self {
        crate::build_mode::force();
        Self::with_limits(value, name, None, None)
    }
    #[inline]
    #[track_caller]
    pub fn read<R>(&self, text: &'static str, f: impl FnOnce(&T) -> R) -> R {
        let name = &Name::Text(text);
        let run = move || {
            let guard = self.0.value.read();
            let r = f(&guard);
            black_box(name);
            r
        };
        scope(&self.0.id, run, None, Location::caller())
    }
}

impl<T> Body<T> {
    #[inline]
    #[track_caller]
    pub fn write<R>(&self, text: &'static str, f: impl FnOnce(&mut T) -> R) -> R {
        let name = &Name::Text(text);
        scope(
            &self.id,
            move || {
                let mut guard = self.value.write();
                let r = f(&mut guard);
                black_box(name);
                r
            },
            None,
            Location::caller(),
        )
    }
}

impl<T> ProfiledRwLock<T> {
    #[inline]
    #[track_caller]
    pub fn write<R>(&self, text: &'static str, f: impl FnOnce(&mut T) -> R) -> R {
        self.0.write(text, f)
    }
}

/// Default limits: absent for the build modes seen here.
#[inline]
pub fn default_limits() -> (Option<Primary>, Option<Secondary>) {
    crate::build_mode::force();
    (None, None)
}

crate::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);

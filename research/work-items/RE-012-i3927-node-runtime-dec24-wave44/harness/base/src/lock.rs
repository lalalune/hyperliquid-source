use crate::bulk;
use parking_lot::RwLock;
use std::{hint::black_box, panic::Location};

/// Name of a lock scope. Only the first variant is seen in #115; the second forces the separate tag word.
#[derive(Clone, Copy)]
pub enum Name {
    Text(&'static str),
    Numbered(u64, u64),
}

impl Name {
    #[inline]
    pub const fn new(text: &'static str) -> Self {
        Self::Text(text)
    }
}

pub struct Id([u64; 5]);

/// The identity is 0x130 bytes after the value in node #115; `N` words in between are not described.
#[repr(C)]
pub struct ProfiledRwLock<T, const N: usize> {
    value: RwLock<T>,
    stats: [u64; N],
    id: Id,
}

/// Stand-in for the outer scopes 0x4f207d0, 0x4f2b1b0, 0x4f1fe90 and 0x4f27090.
pub fn scope<R, F: FnOnce() -> R>(id: &Id, run: F, held: Option<&Id>, site: &'static Location<'static>) -> R {
    let own: fn(&Id, F, Option<&Id>, &'static Location<'static>) -> R = scope::<R, F>;
    black_box((id.0[4], held.is_some(), site));
    bulk!((&raw const id.0).cast(), own as *const u8);
    run()
}

impl<T, const N: usize> ProfiledRwLock<T, N> {
    #[inline]
    #[track_caller]
    pub fn write<R>(&self, text: &'static str, f: impl FnOnce(&mut T) -> R) -> R {
        let value = &self.value;
        let name = &Name::new(text);
        let run = move || {
            let mut guard = value.write();
            let r = f(&mut guard);
            black_box(name);
            r
        };
        scope(&self.id, run, None, Location::caller())
    }
    #[inline]
    #[track_caller]
    pub fn read<R>(&self, text: &'static str, f: impl FnOnce(&T) -> R) -> R {
        let value = &self.value;
        let name = &Name::new(text);
        let run = move || {
            let guard = value.read();
            let r = f(&guard);
            black_box(name);
            r
        };
        scope(&self.id, run, None, Location::caller())
    }
}

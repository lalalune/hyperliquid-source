//! Keep the integrated map method addressable with two by-value captures.
#![forbid(unsafe_code)]
use node115_base::l1_map::Entry;
use std::hint::black_box;

type MapEntry = Entry<'static, u64, u64>;

fn retain<F: FnOnce() -> u64>(_: F) {
    black_box(MapEntry::or_insert_with::<F> as fn(MapEntry, F) -> &'static mut u64);
}

struct Provider(fn([u8; 20], u64, bool) -> u64);

#[inline(never)]
fn lookup(p: &Provider, key: [u8; 20], index: u64, mode: bool) -> u64 {
    (p.0)(key, index, mode)
}

struct Direct<'a>(&'a Provider, &'a [u8; 20], &'a u64);

impl Direct<'_> {
    #[inline(always)]
    fn value(self) -> u64 {
        lookup(self.0, *self.1, *self.2, true)
    }
}

#[repr(C)]
struct Table {
    prefix: [u64; 16],
    row: provider::Context,
}

struct Indirect<'a>(&'a Table, &'a u64, u64);

impl Indirect<'_> {
    #[inline(always)]
    fn value(self) -> u64 {
        provider::resolve(&self.0.row, *self.1, self.2)
    }
}

fn capture(d: Direct<'_>, i: Indirect<'_>) {
    retain(move || d.value());
    retain(move || i.value());
}

fn main() {
    black_box(capture as *const ());
    black_box(lookup as *const ());
}

// Opaque payloads retain fallible destruction across the crate boundary.
// The counter constructor models layout, ownership and the 0x168 callback slot.
use parking_lot::Mutex;
use std::hint::black_box;
use std::sync::Arc;
pub struct Cell<const ID: usize>(Box<dyn Send + Sync>, [u64; ID]);
pub type Ref<const ID: usize> = Arc<Cell<ID>>;
pub struct Writer(pub Box<dyn Send + Sync>);
pub type Log = Arc<Mutex<Writer>>;
pub type Book = Arc<Mutex<usize>>;
pub type Limit = Arc<Mutex<Counter>>;
#[repr(C)]
pub struct Counter {
    pub label: String,
    pub other: Box<dyn Send + Sync>,
    pub words: [u64; 40],
    pub f: fn(u64) -> u64,
    pub tail: [u64; 18],
}
fn noop(x: u64) -> u64 {
    x
}
#[inline(never)]
pub fn counter(period: u64, label: String) -> Counter {
    Counter {
        label,
        other: Box::new(period),
        words: [period; 40],
        f: noop,
        tail: [0; 18],
    }
}
#[inline(never)]
pub fn release(
    a: Ref<1>,
    b: Ref<2>,
    c: Ref<3>,
    d: Ref<4>,
    e: Ref<5>,
    f: Ref<6>,
    g: Ref<7>,
    h: Log,
    i: Book,
    j: Limit,
) {
    drop(black_box((a, b, c, d, e, f, g, h, i, j)))
}

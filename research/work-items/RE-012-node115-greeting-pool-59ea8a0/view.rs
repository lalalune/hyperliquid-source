#[repr(C)]
pub struct Snapshot(std::sync::Arc<Live>, Option<(Vec<u8>, u64)>);

use std::collections::{BTreeMap, VecDeque};
type Side = Result<VecDeque<[u64; 12]>, BTreeMap<[u64; 11], u32>>;

#[repr(C)]
pub struct Book(Side, Side, [u64; 8]);

pub enum Payload {
    Pair(Vec<[u64; 9]>, Vec<[u64; 9]>),
    Book(Book),
    Large(Box<[Block; 3]>),
}

#[repr(C)]
pub struct Message(String, Payload, u64);
pub enum Live {
    Full(Message),
    Empty(u64, [u64; 2]),
    Other,
}
const _: () = assert!(std::mem::size_of::<Live>() == 160);
use std::{
    hint::black_box,
    sync::{Arc, LazyLock},
    time::Instant,
};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Block = [u64; 258];
#[repr(C)]
struct Data {
    header: [u64; 5],
    stamp: u64,
    base: [u64; 570],
    one: Block,
    gap: [u64; 31],
    two: Block,
    gap2: [u64; 31],
    three: Block,
}
#[repr(C)]
pub struct Engine {
    opaque: [u64; 138],
    record: &'static Data,
    rest: [u64; 3],
}
#[repr(C)]
struct Aggregate(String, (Vec<u8>, u64));
#[inline(never)]
// Opaque call with the observed aggregate result shape.
fn encode(r: &&Data, opt: &mut Option<&str>, flag: bool) -> Aggregate {
    let d = black_box((r, flag)).0;
    assert!(black_box(flag));
    black_box(Aggregate(
        black_box(opt).unwrap_or_default().to_string(),
        (Vec::new(), d.stamp),
    ))
}
static MODE: LazyLock<String> = LazyLock::new(|| black_box(String::new()));
#[inline(never)]
fn build(pool: &rayon_core::ThreadPool, engine: &Engine) -> Snapshot {
    pool.install(move || inner(engine))
}
#[inline(always)]
fn inner(engine: &Engine) -> Snapshot {
    let r = &engine.record;
    let start = Instant::now();
    let Aggregate(bytes, pair) = encode(r, &mut None, true);
    let data = engine.record;
    let stamp = data.stamp;

    let value = Arc::new(Live::Full(Message(
        bytes,
        Payload::Large(Box::new([data.one, data.two, data.three])),
        stamp,
    )));
    let _ = LazyLock::force(&MODE);
    let _ = start.elapsed();
    Snapshot(value, Some(pair))
}
#[inline(never)]
pub fn wrapper(pool: &rayon_core::ThreadPool, engine: &Engine) -> Snapshot {
    build(pool, engine)
}
pub fn retain() {
    black_box(wrapper as *const ());
}
const _: () = {
    assert!(std::mem::size_of::<Snapshot>() == 40);
    assert!(std::mem::offset_of!(Engine, record) == 0x450);
    assert!(std::mem::offset_of!(Data, one) == 0x1200);
    assert!(std::mem::offset_of!(Data, two) == 0x1b08);
    assert!(std::mem::offset_of!(Data, three) == 0x2410);
};

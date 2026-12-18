use parking_lot::Mutex;
use std::num::NonZeroU64;

#[repr(C)]
pub struct Context {
    opaque: [u8; 0xb50],
    counter: Mutex<Counter>,
}
#[repr(C)]
struct Counter {
    width: NonZeroU64,
    bucket: u64,
    count: u64,
}
#[inline(always)]
fn increment(counter: &mut Counter) {
    let now = chrono::Utc::now()
        .naive_utc()
        .and_utc()
        .timestamp_millis()
        .max(0) as u64;
    let bucket = now / counter.width.get();
    let due = bucket > counter.bucket;
    if due {
        counter.bucket = bucket;
        let decision = BucketDecision {
            name: "slow_abci_engine_read_increment",
            threshold: 0.01,
            secondary: 0.05,
            due,
        };
        decision.run(|| counter.count = 0, || MAP.lock());
    }
    counter.count = counter.count.saturating_add(1);
}

type Capture<'a> = (&'a Context, &'a Context, &'a &'a str);

#[repr(C)]
pub struct Snapshot(std::sync::Arc<u64>, Option<Vec<u8>>, u64);

use std::collections::{BTreeMap, VecDeque};
#[cfg(small)]
type Key = u64;
#[cfg(swap)]
type Key = u32;
#[cfg(not(any(small, swap)))]
type Key = [u64; 11];
#[cfg(swap)]
type Value = [u64; 11];
#[cfg(not(swap))]
type Value = u32;
type Side = Result<VecDeque<[u64; 12]>, BTreeMap<Key, Value>>;

#[repr(C)]
pub struct Book(Side, Side, [u64; 9]);

pub enum Payload {
    Pair(Vec<[u64; 9]>, Vec<[u64; 9]>),
    Book(Book),
    Large(Box<[u64; 774]>),
}

#[repr(C)]
pub struct Message(String, Payload);
pub enum Live {
    Full(Message),
    Empty([u64; 3]),
    Other,
}
const _: () = assert!(std::mem::size_of::<Live>() == 160);
macro_rules! reader {
    ($name:ident, $dispatch:ident, $output:ty, $sample:expr) => {
        #[inline(never)]
        fn $dispatch(args: Capture<'_>, mode: u32) -> $output {
            std::hint::black_box((args, mode));
            assert!(mode <= 1);
            std::hint::black_box($sample)
        }

        #[inline(never)]
        pub fn $name(ctx: &Context, label: &str) -> $output {
            let out = {
                let name = label;
                $dispatch((ctx, ctx, &name), 1)
            };
            #[cfg(inner_lock)]
            update(ctx);
            #[cfg(not(inner_lock))]
            increment(&mut ctx.counter.lock());
            out
        }
    };
}

reader!(
    snapshot,
    snapshot_mode,
    Snapshot,
    Snapshot(std::sync::Arc::new(0), None, 0)
);
reader!(live, live_mode, Live, Live::Empty([0; 3]));

pub fn retain_readers() {
    std::hint::black_box(std::ptr::drop_in_place::<Book> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Side> as *const ());
    std::hint::black_box(
        <std::collections::btree_map::IntoIter<Key, Value> as Iterator>::next as *const (),
    );
    for address in [
        snapshot as *const (),
        live as *const (),
        snapshot_mode as *const (),
        live_mode as *const (),
    ] {
        std::hint::black_box(address);
    }
}

#[cfg(inner_lock)]
#[inline(always)]
fn update(ctx: &Context) {
    increment(&mut ctx.counter.lock());
}

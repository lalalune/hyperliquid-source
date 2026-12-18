#![forbid(unsafe_code)]
use abci_vmb::*;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn drive<T: serde::Serialize>(v: T) {
    let v = black_box(v);
    let _ = black_box(m1::w(&v));
    let _ = black_box(m2::w(&v));
}

fn main() {
    drive(VmbRecord {
        v: LocalL1Map::Small(VecDeque::new()),
        b: BucketGuard { last_bucket: 1, bucket_millis: 2 },
        m: std::num::NonZeroU64::new(3),
    });
    drive(VmbRecord {
        v: LocalL1Map::Large(BTreeMap::new()),
        b: BucketGuard { last_bucket: 3, bucket_millis: 4 },
        m: None,
    });
}

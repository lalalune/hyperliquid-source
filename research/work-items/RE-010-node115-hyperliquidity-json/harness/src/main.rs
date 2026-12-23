// SPDX-License-Identifier: MIT
//! Drives the JSON reader of the record that keeps one resting order range per spot pair.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use clock::Time;
use p05_json::{L1Map, Oid, exch::Spot, spot_qty::{Px, Sz}};
use std::{hint::black_box, num::NonZeroU64};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The last time bucket in which something ran.
#[derive(serde::Deserialize)]
struct BucketGuard(bucket::BucketGuard);
mod bucket {
    #[derive(serde::Deserialize)]
    pub struct BucketGuard { pub last_bucket: u64, pub bucket_millis: super::NonZeroU64 }
}
impl BucketGuard {
    fn new(bucket_millis: NonZeroU64) -> Self { Self(bucket::BucketGuard { last_bucket: Time::FIRST_YEAR.unix_millis() / bucket_millis, bucket_millis }) }
}
fn every_three_seconds() -> BucketGuard { BucketGuard::new(NonZeroU64::new(3_000).unwrap()) }

#[derive(serde::Deserialize)]
struct Point { o: Option<Oid>, p: Px }
#[derive(serde::Deserialize)]
struct Range { order_sz: Sz, points: Vec<Point> }
#[derive(serde::Deserialize)]
struct Hyperliquidity {
    spot_to_range: L1Map<Spot, Option<Range>>,
    #[serde(default = "every_three_seconds")]
    ensure_order_bucket_guard: BucketGuard,
}
#[derive(serde::Deserialize)]
struct Exchange { hyperliquidity: Hyperliquidity, height: u64 }

#[cfg(feature = "second")]
mod band {
    //! Two users of the I/O error drop next to the reader keep that drop out of line, as in the node's second reader copy.
    use std::{hint::black_box, io::Error};
    pub type Text = serde_json::Deserializer<serde_json::de::StrRead<'static>>;
    pub trait DropIo {
        fn one<T>(&mut self, e: Error);
        fn two<T>(&mut self, e: [Error; 2]);
    }
    impl DropIo for Text {
        #[inline(never)]
        fn one<T>(&mut self, e: Error) { black_box(size_of::<T>()); drop(e) }
        #[inline(never)]
        fn two<T>(&mut self, e: [Error; 2]) { black_box(size_of::<T>()); drop(e) }
    }
}

mod consumer {
    use std::hint::black_box;
    /// Takes a large map apart row by row, as a state transition does.
    #[inline(never)]
    pub fn rows<K, V>(map: std::collections::BTreeMap<K, V>) {
        for row in map { black_box(row); }
    }
}

fn main() {
    let text = std::env::args().nth(1).unwrap_or_default();
    black_box(serde_json::from_str::<Exchange>(&text).ok());
    #[cfg(feature = "second")]
    black_box((<band::Text as band::DropIo>::one::<u8> as fn(_, _), <band::Text as band::DropIo>::two::<u8> as fn(_, _)));
    black_box(consumer::rows::<Spot, Option<Range>> as fn(_));
}

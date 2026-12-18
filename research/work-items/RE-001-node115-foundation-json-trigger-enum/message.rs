// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use std::hint::black_box;
use std::marker::PhantomData;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use alt_state_decode::{book::*, L1Map, Oid};
struct SizedMarket<M>(PhantomData<M>);
impl<M: Market> Market for SizedMarket<M> {
    type Asset = M::Asset;
    type Px = M::Px;
    type Sz = Option<M::Sz>;
}
#[derive(serde::Deserialize)]
#[serde(bound(deserialize = "M: Market"))]
#[allow(dead_code)]
enum UntriggeredOrder<M: Market> {
    #[serde(rename = "s")]
    Trigger(TriggerOrder<M>),
    #[serde(rename = "t")]
    TrailingStop(TrailingStopOrder<M>),
}

/// Keeps one use of an I/O error behind a vtable in the codegen unit that holds the MessagePack readers.
/// With such a use LLVM leaves the drop glue of the error taking a pointer, as the 209-byte copy in #115 does.
pub trait Keep {
    fn keep(&self, error: std::io::Error);
}
impl<R, C: rmp_serde::config::SerializerConfig> Keep for rmp_serde::Deserializer<R, C> {
    #[inline(never)]
    fn keep(&self, error: std::io::Error) {
        std::hint::black_box(&error as &dyn std::error::Error);
    }
}
pub fn keep_error_vtable(error: std::io::Error) {
    rmp_serde::Deserializer::from_read_ref(&b""[..]).keep(error)
}
fn main() {
    let bytes = black_box(&[][..]);
    #[cfg(not(control))]
    black_box(keep_error_vtable as *const ());
    let _ = black_box(rmp_serde::from_slice::<
        L1Map<Oid, UntriggeredOrder<SizedMarket<PerpMarket>>>,
    >(bytes));
    let _ = black_box(rmp_serde::from_slice::<
        L1Map<Oid, UntriggeredOrder<SizedMarket<SpotMarket>>>,
    >(bytes));
}

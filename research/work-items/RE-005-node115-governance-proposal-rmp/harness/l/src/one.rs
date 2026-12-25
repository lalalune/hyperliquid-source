#![forbid(unsafe_code)]
#![allow(dead_code)]
#![recursion_limit = "512"]
//! `Serialize` side of the #115 trading state: the type library of RE-010-alt-trading-state-json-trackers-and-value
//! with encoders in place of its decoders. Fields that the decoder defaults are left out when they equal the default.
//! Built as a binary: rustc then calls functions of other codegen units directly, not through the GOT.
include!("body.rs");

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    // A second user of this writer in another codegen unit: it then returns its result pointer, as in the node.
    #[cfg(leverage)] std::hint::black_box(<exch::Leverage as serde::Serialize>::serialize::<&mut rmp_serde::Serializer<Vec<u8>>> as fn(&_, _) -> _);
    run_all();
}

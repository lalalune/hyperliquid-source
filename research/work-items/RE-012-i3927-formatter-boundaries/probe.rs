//! Object-only witnesses for runtime formatting tables on node #115.
#![allow(dead_code)]
use std::fmt;

#[path = "../RE-012-i3927-node-runtime-dec24-wave10/harness/src/jem_shim.rs"]
mod jem_shim;
#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;
#[path = "../RE-012-i3927-node-runtime-first-party-logic-wave5/harness/dep/src/lib.rs"]
mod overflow;

// Layout and field order from the client write and local status comparisons.
#[derive(Debug)]
pub struct Hardfork {
    pub version: u64,
    pub round: u64,
}
#[derive(Debug)]
pub struct GossipStatus {
    pub hardfork_height: u64,
    pub latest_height: u64,
    pub hardfork: Hardfork,
    pub latest_consensus_round: Option<u64>,
}

#[no_mangle]
pub fn status<'a>(s: &'a &'a GossipStatus) -> &'a dyn fmt::Debug {
    s
}
#[no_mangle]
pub fn overflow(s: &overflow::Overflow) -> &dyn fmt::Debug {
    s
}
#[no_mangle]
pub fn node_error(e: &error::NodeError) -> &dyn fmt::Debug {
    e
}

trait Expected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result;
}

macro_rules! expectation {
    ($name:ident, $fn:ident) => {
        pub struct $name;
        impl Expected for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!("struct ", stringify!($name)))
            }
        }

        #[no_mangle]
        fn $fn(s: &$name) -> &dyn Expected {
            s
        }
    };
}
expectation!(IndexedArtifactSerde, indexed);
expectation!(SignedIndexedUpload, signed);

#[no_mangle]
pub fn hex_error(e: &rustc_hex::FromHexError) -> &dyn fmt::Debug {
    e
}

fn main() {
    std::hint::black_box((
        hex_error as *const (),
        indexed as *const (),
        signed as *const (),
        status as *const (),
        overflow as *const (),
        node_error as *const (),
    ));
}

#[no_mangle]
pub static NODE_DROP: unsafe fn(*mut error::NodeError) = std::ptr::drop_in_place;
#[no_mangle]
pub static CONSENSUS_DROP: unsafe fn(*mut error::ConsensusError) = std::ptr::drop_in_place;
#[no_mangle]
pub static STRING_DROP: unsafe fn(*mut String) = std::ptr::drop_in_place;

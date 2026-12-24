// MIT. Node #115 0x232a940 and 0x5b550b0: `Clone` of the alloy block header (vendored alloy-consensus).
#[cfg(not(feature = "run"))]
mod jem_shim;

use alloy_consensus::Header;
use std::hint::black_box;

#[cfg(not(feature = "run"))]
#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;

// Three users (with `Vec<Header>::clone` below) keep the clone out of line, as in the node.
#[inline(never)]
fn clone_header(header: &Header, calls: &mut u64) -> Header {
    *calls += 1;
    let copy = header.clone();
    *calls += 1;
    copy
}
#[inline(never)]
fn clone_unused(header: &Header) {
    black_box(header.clone());
}

#[cfg(feature = "run")]
fn check() {
    use alloy_consensus::private::alloy_primitives::{B256, U256};
    let b = |x: u8| B256::repeat_byte(x);
    // Each bit of `set` turns on one optional field.
    for set in 0..256u32 {
        let on = |i: u32| set >> i & 1 == 1;
        let header = Header {
            parent_hash: b(1),
            state_root: b(2),
            difficulty: U256::from(3),
            number: 4,
            gas_limit: 5,
            extra_data: vec![6u8; (set % 40) as usize].into(),
            mix_hash: b(7),
            base_fee_per_gas: on(0).then_some(8),
            withdrawals_root: on(1).then_some(b(9)),
            blob_gas_used: on(2).then_some(10),
            excess_blob_gas: on(3).then_some(11),
            parent_beacon_block_root: on(4).then_some(b(12)),
            requests_hash: on(5).then_some(b(13)),
            block_access_list_hash: on(6).then_some(b(14)),
            slot_number: on(7).then_some(15),
            ..Default::default()
        };
        assert!(black_box(clone_header as fn(&Header, &mut u64) -> Header)(&header, &mut 0) == header);
    }
    println!("256");
}

fn main() {
    black_box(clone_header as *const ());
    black_box(clone_unused as *const ());
    black_box(<Vec<Header> as Clone>::clone as *const ());
    #[cfg(feature = "run")]
    check();
}

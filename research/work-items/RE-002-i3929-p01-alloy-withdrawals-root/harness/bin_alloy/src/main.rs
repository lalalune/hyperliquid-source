#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use alloy_primitives::{B256, Signature, U256};
use alloy_trie::Nibbles;
use std::hint::black_box;

fn main() {
    let raw = black_box(vec![0x12u8; 64]);
    let keys = black_box(vec![
        (Nibbles::unpack([0x01u8; 32]), vec![0xaa; 32]),
        (Nibbles::unpack([0x02u8; 32]), vec![0xbb; 16]),
    ]);
    let pairs = black_box(vec![
        (B256::repeat_byte(0x01), vec![0xaa; 32]),
        (B256::repeat_byte(0x02), vec![0xbb; 32]),
    ]);
    let sig = black_box(Signature::new(U256::from(1), U256::from(2), false));

    let a = hl_i3929_alloy_lib::exercise_trie(&keys, &pairs);
    let b = hl_i3929_alloy_lib::exercise_nybbles(&raw);
    let c = hl_i3929_alloy_lib::exercise_consensus(&raw, sig);
    let d = hl_i3929_alloy_lib::exercise_keccak_and_sol(&raw);
    let w = black_box(vec![alloy_eips::eip4895::Withdrawal::default(); 3]);
    let e = hl_i3929_alloy_lib::exercise_withdrawals_a(&w);
    let f = hl_i3929_alloy_lib::exercise_withdrawals_b(&w);
    black_box((a, b, c, d, e, f));
}

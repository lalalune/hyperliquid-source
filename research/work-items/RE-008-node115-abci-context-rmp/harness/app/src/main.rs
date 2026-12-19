//! Driver for the abci context MessagePack writer. Only built, never run.
use ctx::*;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let t = DateTime::from_timestamp(black_box(1_700_000_000), 0).unwrap().naive_utc();
    let c = black_box(AbciContext {
        hardfork_height: 1,
        hardfork: Hardfork { version: 2, round: 3 },
        height: 4,
        tx_index: black_box(Some(5)),
        round: Round(6),
        time: t,
        prev_time: t,
        next_oid: 7,
        next_lid: 8,
        next_twap_id: 9,
        system_nonce: SystemNonce(10),
        use_system_nonce: black_box(true),
        mac: 11,
    });
    let _ = black_box(named::w(&c));
    let _ = black_box(compact::w(&c));
    let h = black_box(HardforkHolder { hardfork: Hardfork { version: 1, round: 2 }, n: 3, a: 4, b: 5, c: 6, d: 7, e: 8, f1: black_box(false), f2: black_box(true), f3: black_box(false) });
    let _ = black_box(named::w(&h));
    let _ = black_box(compact::w(&h));
}

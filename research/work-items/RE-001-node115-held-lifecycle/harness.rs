#[path = "../../../src/node115-base/src/lock_id/held.rs"]
mod held;
#[path = "../../../src/node115-base/src/lock_id/snapshot.rs"]
mod snapshot;

use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Compiled and disassembled, never run.
fn main() {
    let storage = black_box(&held::HELD);
    let query = black_box(held::Query {
        identity: held::Identity {
            bytes: b"key",
            word: 1,
            token: 2,
        },
        enabled: 1,
    });
    black_box(held::contains(&query));
    black_box(held::contains_in(storage, &query.identity));
    black_box(snapshot::snapshot(storage));
}

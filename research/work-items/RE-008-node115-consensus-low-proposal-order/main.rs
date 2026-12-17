//! Link the consensus crate's actual ordering implementation in isolation.
#![forbid(unsafe_code)]

#[path = "../../../src/node115-consensus/src/voting/proposal_order.rs"]
mod proposal_order;

use proposal_order::{order_proposal_batches, ProposalBatch};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(order_proposal_batches as fn(&mut [ProposalBatch]));
}

#[test]
fn signed_primary_unsigned_ties_stable_payload() {
    use proposal_order::ProposalOrderKey as Key;

    assert_eq!(size_of::<ProposalBatch>(), 64);
    assert_eq!(std::mem::offset_of!(ProposalBatch, key), 48);
    let keys = [
        Key(0, 0, 0),
        Key(-1, u32::MAX, 0),
        Key(-1, 0, u32::MAX),
        Key(-1, 0, 1),
        Key(i32::MIN, 0, 0),
        Key(-1, 0, 1),
    ];
    let mut rows: Vec<_> = keys
        .into_iter()
        .enumerate()
        .map(|(i, key)| ProposalBatch {
            key,
            auxiliary: i as u64,
            size: (100 - i) as u64,
            hash: [i as u8; 32],
        })
        .collect();
    let expected = [4, 3, 5, 2, 1, 0].map(|i| rows[i].clone());
    order_proposal_batches(&mut rows);
    assert_eq!(rows, expected);
}

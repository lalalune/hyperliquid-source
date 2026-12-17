use node115_consensus::voting::{
    HotStuffVoteState, ProposalStep, proposal_order::ProposalOrderKey,
    proposal_ring::ProposalRecord,
};
use std::collections::VecDeque;
fn main() {
    for cap in [1usize, 2, 3, 5, 11, 21, 101] {
        for head in 0..cap {
            for len in 0..=cap {
                let mut q = VecDeque::with_capacity(cap);
                for i in 0..head + len {
                    if i >= cap {
                        q.pop_front();
                    }
                    let id = (i % cap) as u8;
                    q.push_back(ProposalRecord {
                        hash: [id; 32],
                        date: 0x201e,
                        seconds: (id % 5).into(),
                        nanos: 0,
                        opaque: [255; 60],
                        backing: 1000 + u64::from(id),
                        auxiliary: u64::MAX,
                    });
                }
                while q.len() > len {
                    q.pop_front();
                }
                let mut state = HotStuffVoteState::default();
                state.excluded_batches.insert([3; 32]);
                let step = ProposalStep::<()>::AncestorsReady {
                    excluded: [[2; 32]].into(),
                };
                let mut reads = vec![];
                let mut mark = 7;
                let selected = step.select_proposal_ring(
                    &state,
                    &q,
                    |ptr| {
                        reads.push(ptr);
                        if ptr == 1011 { 5_000_000 } else { 1 }
                    },
                    ProposalOrderKey(0x201e, 11, 0),
                    8,
                    &mut mark,
                    0,
                );
                let ids = selected
                    .unwrap_or_default()
                    .iter()
                    .map(|h| h[0])
                    .collect::<Vec<_>>();
                println!(
                    "{cap} {head} {len} {} {reads:?} {ids:?} {mark}",
                    q.as_slices().0.len()
                );
            }
        }
    }
}

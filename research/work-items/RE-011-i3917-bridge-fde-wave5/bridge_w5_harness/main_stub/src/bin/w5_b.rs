#![forbid(unsafe_code)]

use base_stub::{DepositVotes72, EthEventId, L1Map, maybe_shrink};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

#[inline(never)]
fn btree_remove_eth_dv(
    bt: &mut BTreeMap<EthEventId, DepositVotes72>,
    key: &EthEventId,
) -> Option<DepositVotes72> {
    bt.remove(key)
}

#[inline(never)]
fn remove_eth_dv(
    map: &mut L1Map<EthEventId, DepositVotes72>,
    key: &EthEventId,
) -> Option<DepositVotes72> {
    let res = match map {
        L1Map::Small(dq) => {
            let idx = dq.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
            dq.remove(idx).map(|(_, v)| v)
        }
        L1Map::Large(bt) => btree_remove_eth_dv(bt, key),
    };
    maybe_shrink(map);
    res
}

mod outlines {
    use super::*;

    #[inline(never)]
    pub fn d1(m: BTreeMap<EthEventId, DepositVotes72>) {
        black_box(1u64);
        drop(m);
    }

    #[inline(never)]
    pub fn d2(m: BTreeMap<EthEventId, DepositVotes72>) {
        black_box(2u64);
        drop(m);
    }

    #[inline(never)]
    pub fn d3(m: BTreeMap<EthEventId, DepositVotes72>) {
        black_box(3u64);
        drop(m);
    }

    #[inline(never)]
    pub fn d4(m: BTreeMap<EthEventId, DepositVotes72>) {
        black_box(4u64);
        drop(m);
    }

    #[inline(never)]
    pub fn o1(x: Option<DepositVotes72>) {
        black_box(1u64);
        drop(x);
    }

    #[inline(never)]
    pub fn o2(x: Option<DepositVotes72>) {
        black_box(2u64);
        drop(x);
    }

    #[inline(never)]
    pub fn v1(m: BTreeMap<EthEventId, DepositVotes72>) -> Vec<(EthEventId, DepositVotes72)> {
        m.into_iter().collect()
    }

    #[inline(never)]
    pub fn v2(
        m: BTreeMap<EthEventId, DepositVotes72>,
        out: &mut Vec<Vec<(EthEventId, DepositVotes72)>>,
    ) {
        out.push(m.into_iter().collect());
    }
}

fn main() {
    let mut mdv = black_box(L1Map::Small(VecDeque::<(EthEventId, DepositVotes72)>::new()));
    let _ = black_box(L1Map::Large(BTreeMap::<EthEventId, DepositVotes72>::new()));
    let _ = black_box(DepositVotes72 {
        decided: None,
        votes: L1Map::Small(VecDeque::new()),
    });
    let _ = black_box(DepositVotes72 {
        decided: Some([0; 4]),
        votes: L1Map::Large(BTreeMap::new()),
    });
    let ek = black_box(EthEventId {
        a: 0,
        h: [0; 32],
        b: 0,
        c: 0,
        d: 0,
    });
    let fp: fn(&mut L1Map<EthEventId, DepositVotes72>, &EthEventId) -> Option<DepositVotes72> =
        remove_eth_dv;
    let _ = black_box(black_box(fp)(&mut mdv, &ek));
    let _ = black_box(outlines::v1(black_box(BTreeMap::new())));
    let mut outs = black_box(Vec::new());
    outlines::v2(black_box(BTreeMap::new()), &mut outs);
    outlines::d1(black_box(BTreeMap::new()));
    outlines::d2(black_box(BTreeMap::new()));
    outlines::d3(black_box(BTreeMap::new()));
    outlines::d4(black_box(BTreeMap::new()));
    outlines::o1(black_box(None));
    outlines::o2(black_box(None));
}

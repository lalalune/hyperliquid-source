#![forbid(unsafe_code)]
use abci_rmp_w9::*;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;


fn drive<T: serde::Serialize>(v: T) {
    let v = black_box(v);
    let _ = black_box(m1::w(&v));
    let _ = black_box(m2::w(&v));
}

fn main() {
    drive(LinkCompany::Alpha { first_user: User::repeat_byte(1), second_user: User::repeat_byte(2) });
    drive(LinkCompany::Beta { owner: User::repeat_byte(1), delegate: User::repeat_byte(2), payer: User::repeat_byte(3) });
    drive(S276 {
        mptc: NMptc(1),
        ptc: NPtc(2),
    });
    drive(S323 {
        e: Some(1.5),
        er: OutEr {
            pad: [0; 6],
            len: 1,
        },
    });
    drive(OracleKindMap(OkmInner { a: 4, b: 5, c: 6 }));
    drive(S353 {
        u: OracleKindMap(OkmInner { a: 1, b: 2, c: 3 }),
        _pad: [0; 0x30],
        l: OracleKind::Oracle,
    });
    drive(S431 {
        ntt: L1Map::Small(VecDeque::new()),
    });
    drive(S434 {
        user_to_staking_link2: L1Map::Small(VecDeque::new()),
    });
    drive(S499 {
        initial_round: NInitR1(1),
        round_to_val: L1Map::Small(VecDeque::new()),
    });
    drive(S519 {
        initial_round: NInitR2(2),
        round_to_val: L1Map::Small(VecDeque::new()),
    });
    drive(S508 {
        epoch_values: S499 {
            initial_round: NInitR1(1),
            round_to_val: L1Map::Small(VecDeque::new()),
        },
        period: NPeriod1(10),
        current: vec![HeapElem {
            a: 1,
            b: 2,
            c: 3,
            d: 4,
        }],
        n_keep: 5,
        current_round: NCurR1(2),
    });
    drive(S511 {
        current: OutPad { x: [0; 9] },
        epoch_values: S519 {
            initial_round: NInitR2(1),
            round_to_val: L1Map::Small(VecDeque::new()),
        },
        period: NPeriod2(10),
        n_keep: 5,
        current_round: NCurR2(2),
    });
    drive(S766 {
        running_heap: vec![HeapElem {
            a: 1,
            b: 2,
            c: 3,
            d: 4,
        }],
        user_to_id_to_state: L1Map::Large(BTreeMap::new()),
        user_to_id_to_waiting: L1Map::Small(VecDeque::new()),
    });
    let mk6 = || S767Field6(BigVal([0; 6]));
    drive(S767Field6Host {
        v0: mk6(),
        v1: mk6(),
        v2: mk6(),
        v3: mk6(),
        v4: mk6(),
        v5: mk6(),
        v6: mk6(),
        v7: mk6(),
    });
    drive(S767 {
        epoch_states: L1Map::Small(VecDeque::new()),
        cur_epoch_state: OutPad { x: [0; 6] },
        epoch_duration_seconds: NEpochDur(1),
        active_epoch: NActEpoch(2),
        cur_epoch: NCurEpoch(3),
        extra: mk6(),
    });
    drive(S781 {
        m: Some(1.0),
        v: L1Map::Small(VecDeque::new()),
        b: OutPad { x: [0; 4] },
    });
    drive(S897 {
        at2: L1Map::Small(VecDeque::new()),
        prune_bucket_guard: OutPad { x: [0; 2] },
        hc: OutPad { x: [0; 2] },
        active: true,
    });
    drive(Local766 {
        running_heap: vec![HeapElem {
            a: 1,
            b: 2,
            c: 3,
            d: 4,
        }],
        user_to_id_to_state: LocalL1Map::Large(BTreeMap::new()),
        user_to_id_to_waiting: LocalL1Map::Small(VecDeque::new()),
    });
    drive(Local781 {
        m: Some(1.0),
        v: LocalL1Map::Small(VecDeque::new()),
        b: OutPad { x: [0; 4] },
    });
    drive(Local524 {
        spot_to_range: LocalL1Map::Small(VecDeque::new()),
        ensure_order_bucket_guard: OutPad { x: [0; 2] },
    });
    drive(String::from("hi"));
    drive(42u64);
    drive(3.14f64);
}

#![forbid(unsafe_code)]
use abci_rmp_w10::*;
use std::collections::VecDeque;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn drive<T: serde::Serialize>(v: T) {
    let v = black_box(v);
    let _ = black_box(m1::w(&v));
    let _ = black_box(m2::w(&v));
}

fn tf<const TAG: usize, const N: usize>() -> TagField<TAG, N> {
    TagField { x: [0; N] }
}

fn mk_s1454() -> S1454 {
    S1454 {
        stakes: OutPad { x: [0; 17] },
        opt_nt: Some(N1454Opt(1)),
        c10: tf(),
        validator_to_profile: OutPad { x: [0; 4] },
        c6: tf(),
        c7: tf(),
        c9: tf(),
        jail_until: DynMap([0; 4]),
        signer_unjail: DynMap([0; 4]),
        c13: tf(),
        c16: tf(),
        c18: tf(),
        c19: tf(),
        c23: tf(),
        stakes_decay_bg: DynBG([0; 2]),
        stage_reward_bg: DynBG([0; 2]),
        dist_reward_bg: DynBG([0; 2]),
        allowed_validators: vec![BigVal([0; 6])],
        broadcasters: vec![BigVal([0; 7])],
        self_delegation_req: DynU64(1),
        c21: tf(),
        c22: tf(),
        gms: NF64L3(1.0),
        vms: NF64L3(2.0),
        lsc: DynTime([1, 2, 3]),
        allow_all_validators: true,
    }
}

fn main() {
    drive(S279 { m: NM279(1), n: 2 });
    drive(HostAddr352 {
        v0: Some(Addr352([1; 20])),
        v1: None,
        v2: Some(Addr352([2; 20])),
        v3: None,
        v4: Some(Addr352([3; 20])),
        v5: None,
        v6: Some(Addr352([4; 20])),
        v7: None,
    });
    let mk_h = || H716 {
        q: true,
        l: Some(H256Val([1; 32])),
    };
    drive(HostH716 {
        v0: mk_h(),
        v1: mk_h(),
        v2: mk_h(),
        v3: mk_h(),
        v4: mk_h(),
        v5: mk_h(),
        v6: mk_h(),
        v7: mk_h(),
    });
    let mkd = || Delegations713 {
        user_to_delegations: L1Map::Small(VecDeque::new()),
        validator_to_state: L1Map::Small(VecDeque::new()),
    };
    drive(HostDel713 {
        v0: mkd(),
        v1: mkd(),
        v2: mkd(),
        v3: mkd(),
        v4: mkd(),
        v5: mkd(),
        v6: mkd(),
        v7: mkd(),
    });
    drive(HostDynU64 {
        v0: DynU64(0),
        v1: DynU64(1),
        v2: DynU64(2),
        v3: DynU64(3),
        v4: DynU64(4),
        v5: DynU64(5),
        v6: DynU64(6),
        v7: DynU64(7),
    });
    drive(HostF64L3 {
        v0: NF64L3(0.0),
        v1: NF64L3(1.0),
        v2: NF64L3(2.0),
        v3: NF64L3(3.0),
        v4: NF64L3(4.0),
        v5: NF64L3(5.0),
        v6: NF64L3(6.0),
        v7: NF64L3(7.0),
    });
    drive(HostOptN1454 {
        v0: Some(N1454Opt(1)),
        v1: None,
        v2: Some(N1454Opt(2)),
        v3: None,
        v4: Some(N1454Opt(3)),
        v5: None,
        v6: Some(N1454Opt(4)),
        v7: None,
    });
    let bg = || DynBG([1, 2]);
    drive(HostDynBG {
        v0: bg(),
        v1: bg(),
        v2: bg(),
        v3: bg(),
        v4: bg(),
        v5: bg(),
        v6: bg(),
        v7: bg(),
    });
    let dm = || DynMap([0; 4]);
    drive(HostDynMap {
        v0: dm(),
        v1: dm(),
        v2: dm(),
        v3: dm(),
        v4: dm(),
        v5: dm(),
        v6: dm(),
        v7: dm(),
    });
    let dt = || DynTime([1, 2, 3]);
    drive(HostDynTime {
        v0: dt(),
        v1: dt(),
        v2: dt(),
        v3: dt(),
        v4: dt(),
        v5: dt(),
        v6: dt(),
        v7: dt(),
    });
    drive(HostC6 { v0: tf(), v1: tf(), v2: tf(), v3: tf(), v4: tf(), v5: tf(), v6: tf(), v7: tf() });
    drive(HostC7 { v0: tf(), v1: tf(), v2: tf(), v3: tf(), v4: tf(), v5: tf(), v6: tf(), v7: tf() });
    drive(HostC9 { v0: tf(), v1: tf(), v2: tf(), v3: tf(), v4: tf(), v5: tf(), v6: tf(), v7: tf() });
    drive(HostC10 { v0: tf(), v1: tf(), v2: tf(), v3: tf(), v4: tf(), v5: tf(), v6: tf(), v7: tf() });
    drive(HostC13 { v0: tf(), v1: tf(), v2: tf(), v3: tf(), v4: tf(), v5: tf(), v6: tf(), v7: tf() });
    drive(HostC16 { v0: tf(), v1: tf(), v2: tf(), v3: tf(), v4: tf(), v5: tf(), v6: tf(), v7: tf() });
    drive(HostC18 { v0: tf(), v1: tf(), v2: tf(), v3: tf(), v4: tf(), v5: tf(), v6: tf(), v7: tf() });
    drive(HostC19 { v0: tf(), v1: tf(), v2: tf(), v3: tf(), v4: tf(), v5: tf(), v6: tf(), v7: tf() });
    drive(HostC21 { v0: tf(), v1: tf(), v2: tf(), v3: tf(), v4: tf(), v5: tf(), v6: tf(), v7: tf() });
    drive(HostC22 { v0: tf(), v1: tf(), v2: tf(), v3: tf(), v4: tf(), v5: tf(), v6: tf(), v7: tf() });
    drive(HostC23 { v0: tf(), v1: tf(), v2: tf(), v3: tf(), v4: tf(), v5: tf(), v6: tf(), v7: tf() });
    drive(HostS1454 {
        v0: mk_s1454(),
        v1: mk_s1454(),
        v2: mk_s1454(),
        v3: mk_s1454(),
        v4: mk_s1454(),
        v5: mk_s1454(),
        v6: mk_s1454(),
        v7: mk_s1454(),
    });
    drive(String::from("hi"));
    drive(42u64);
}

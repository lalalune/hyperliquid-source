#![forbid(unsafe_code)]
use app::*;
use std::collections::VecDeque;
use std::hint::black_box;

fn mk_l1<const N: usize>() -> L1Map<u64, BigVal<N>> {
    L1Map::Small(VecDeque::new())
}

fn mk_cstaking() -> CStaking {
    CStaking {
        stakes: OutPad { x: [0; 17] },
        opt_nt: Some(OptU64B(1)),
        c10: TagField { x: [0; 7] },
        validator_to_profile: L1MapInline(mk_l1::<13>()),
        c6: TagField { x: [0; 8] }, c7: TagField { x: [0; 4] }, c9: TagField { x: [0; 11] },
        jail_until: DynMap([0; 4]), signer_unjail: DynMap([0; 4]),
        c13: TagField { x: [0; 4] }, c16: TagField { x: [0; 4] },
        c18: TagField { x: [0; 4] }, c19: TagField { x: [0; 8] }, c23: TagField { x: [0; 4] },
        stakes_decay_bg: DynBG([0; 2]), stage_reward_bg: DynBG([0; 2]), dist_reward_bg: DynBG([0; 2]),
        allowed_validators: Vec::new(), broadcasters: Vec::new(),
        self_delegation_req: DynU64(0),
        c21: TagField { x: [0; 3] }, c22: TagField { x: [0; 3] },
        gms: NF64L3(1.0), vms: NF64L3(2.0), lsc: DynTime([0; 3]),
        allow_all_validators: true,
    }
}

macro_rules! run_both {
    ($v:expr) => {{
        let x = black_box($v);
        let _ = black_box(m1::w(&x));
        let _ = black_box(m2::w(&x));
        let _ = black_box(m3::w(&x));
        let _ = black_box(m4::w(&x));
    }};
}

macro_rules! mk8 {
    ($S:ident, $f:expr) => {
        $S { v0: $f, v1: $f, v2: $f, v3: $f, v4: $f, v5: $f, v6: $f, v7: $f }
    };
}

fn main() {
    run_both!(mk8!(HM48K3, M48K3(mk_l1::<5>())));
    run_both!(mk8!(HM48K20, M48K20(mk_l1::<5>())));
    run_both!(mk8!(HM48K24, M48K24(mk_l1::<5>())));
    run_both!(mk8!(HM48K32, M48K32(mk_l1::<5>())));
    run_both!(mk8!(HM80K20, M80K20(mk_l1::<9>())));
    run_both!(mk8!(HM168K3, M168K3(mk_l1::<20>())));
    run_both!(mk8!(HM208K3, M208K3(mk_l1::<25>())));
    run_both!(mk8!(HM56K17, M56K17(mk_l1::<6>())));
    run_both!(mk8!(HM56K3, M56K3(mk_l1::<6>())));
    run_both!(mk8!(HM32K3, M32K3(mk_l1::<3>())));
    run_both!(mk8!(HM40H, M40H(mk_l1::<4>())));
    run_both!(mk8!(HTokState, M32T(mk_l1::<3>())));
    run_both!(mk8!(HWo, M16C(mk_l1::<1>())));

    run_both!(mk8!(HOptU64A, Some(OptU64A(1))));
    run_both!(mk8!(HOptU64B, Some(OptU64B(2))));
    run_both!(mk8!(HOptU64C, Some(OptU64C(3))));
    run_both!(mk8!(HOptNiche2, Some(NicheU32Eq2::A { a: 1, b: 2, c: String::new() })));

    run_both!(mk8!(HU64K3, U64K3(1)));
    run_both!(mk8!(HU64K20, U64K20(2)));
    run_both!(mk8!(HU64K25, U64K25(3)));
    run_both!(mk8!(HU64K22, U64K22(4)));

    run_both!(mk8!(HF64L3, NF64L3(1.0)));
    run_both!(mk8!(HRefK3, TagField { x: [0; 4] }));
    run_both!(mk8!(HRefK7, TagField { x: [0; 4] }));
    run_both!(mk8!(HRefK9, TagField { x: [0; 4] }));
    run_both!(mk8!(HRefK19, TagField { x: [0; 4] }));
    run_both!(mk8!(HRefK21, TagField { x: [0; 4] }));
    run_both!(mk8!(HRefDyn, TagField { x: [0; 4] }));
    run_both!(mk8!(HVecDyn, Vec::new()));

    run_both!(mk8!(HDynU64, DynU64(1)));
    run_both!(mk8!(HDynBG, DynBG([0; 2])));
    run_both!(mk8!(HDynMap, DynMap([0; 4])));
    run_both!(mk8!(HDynTime, DynTime([0; 3])));
    run_both!(mk8!(HC6, TagField { x: [0; 8] }));
    run_both!(mk8!(HC7, TagField { x: [0; 4] }));
    run_both!(mk8!(HC9, TagField { x: [0; 11] }));
    run_both!(mk8!(HC10, TagField { x: [0; 7] }));
    run_both!(mk8!(HC13, TagField { x: [0; 4] }));
    run_both!(mk8!(HC16, TagField { x: [0; 4] }));
    run_both!(mk8!(HC18, TagField { x: [0; 4] }));
    run_both!(mk8!(HC19, TagField { x: [0; 8] }));
    run_both!(mk8!(HC21, TagField { x: [0; 3] }));
    run_both!(mk8!(HC22, TagField { x: [0; 3] }));
    run_both!(mk8!(HC23, TagField { x: [0; 4] }));
    run_both!(mk8!(HCStaking, mk_cstaking()));
    run_both!(SbUse { alpha: Sb(true), be: Sb(false), gam: 3, dd: Sb(true), eee: Sb(false), ffff: Sb(true), g5: Sb(false), h66: Sb(true), i777: Sb(false) });
    run_both!(mk8!(HMsc, Msc { apw: Ape(1.0), ape: true, tse: false, mts: 1, nts: 2, uts: M32U(mk_l1::<3>()), scri: Sb(true) }));
}

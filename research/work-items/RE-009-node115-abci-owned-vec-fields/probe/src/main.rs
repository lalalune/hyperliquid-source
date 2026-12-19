#![forbid(unsafe_code)]
use app::*;
use std::hint::black_box;
use std::num::{NonZeroU32, NonZeroU64};
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn drive<T: serde::Serialize>(v: T) {
    let v = black_box(v);
    let _ = black_box(m1::w(&v));
    let _ = black_box(m2::w(&v));
    let _ = black_box(m3::w(&v));
    let _ = black_box(m4::w(&v));
}

fn mk_ti() -> TimeInner {
    TimeInner {
        nz: NonZeroU32::new(1).unwrap(),
        a: 1,
        b: 2,
    }
}

fn main() {
    let ndt = chrono::NaiveDate::from_ymd_opt(2024, 1, 2).unwrap().and_hms_opt(3, 4, 5).unwrap();
    drive(HostNdtDyn { v0: ndt, v1: ndt, v2: ndt, v3: ndt, v4: ndt, v5: ndt, v6: ndt, v7: ndt });
    drive(HostBwf { v0: 1, v1: 2, v2: 3, v3: 4, v4: 5, v5: 6, v6: 7, v7: 8 });
    let hs: std::collections::BTreeSet<u32> = [1u32, 2].into_iter().collect();
    drive(HostHalted { v0: hs.clone(), v1: hs.clone(), v2: hs.clone(), v3: hs.clone(), v4: hs.clone(), v5: hs.clone(), v6: hs.clone(), v7: hs });
    let o = || OutOfLine([1, 2, 3, 4]);
    drive(HostMoh { v0: o(), v1: o(), v2: o(), v3: o(), v4: o(), v5: o(), v6: o(), v7: o() });
    drive(HostMrb {
        v0: Some(NMrb(1)),
        v1: None,
        v2: Some(NMrb(2)),
        v3: None,
        v4: Some(NMrb(3)),
        v5: None,
        v6: Some(NMrb(4)),
        v7: None,
    });
    drive(HostRes {
        v0: Some(NRes(1)),
        v1: None,
        v2: Some(NRes(2)),
        v3: None,
        v4: Some(NRes(3)),
        v5: None,
        v6: Some(NRes(4)),
        v7: None,
    });
    drive(HostHlp {
        v0: Some(NHlp(1)),
        v1: None,
        v2: Some(NHlp(2)),
        v3: None,
        v4: Some(NHlp(3)),
        v5: None,
        v6: Some(NHlp(4)),
        v7: None,
    });
    drive(HostFrz {
        v0: Some(NFrz(1)),
        v1: None,
        v2: Some(NFrz(2)),
        v3: None,
        v4: Some(NFrz(3)),
        v5: None,
        v6: Some(NFrz(4)),
        v7: None,
    });
    drive(HostTok {
        v0: Some(NTok(1)),
        v1: None,
        v2: Some(NTok(2)),
        v3: None,
        v4: Some(NTok(3)),
        v5: None,
        v6: Some(NTok(4)),
        v7: None,
    });
    drive(HostOptU64Dyn {
        v0: Some(1),
        v1: None,
        v2: Some(2),
        v3: None,
        v4: Some(3),
        v5: None,
        v6: Some(4),
        v7: None,
    });
    drive(HostOptAddr {
        v0: Some(Address(AddrInner([0; 20]))),
        v1: None,
        v2: None,
        v3: None,
        v4: None,
        v5: None,
        v6: None,
        v7: None,
    });
    drive(HostF64Len3 {
        v0: NF64(1.0),
        v1: NF64(2.0),
        v2: NF64(3.0),
        v3: NF64(4.0),
        v4: NF64(5.0),
        v5: NF64(6.0),
        v6: NF64(7.0),
        v7: NF64(8.0),
    });
    drive(HostU64Len22 {
        v0: NU64L22(1),
        v1: NU64L22(2),
        v2: NU64L22(3),
        v3: NU64L22(4),
        v4: NU64L22(5),
        v5: NU64L22(6),
        v6: NU64L22(7),
        v7: NU64L22(8),
    });
    drive(HostTimeDyn {
        v0: Time(mk_ti()),
        v1: Time(mk_ti()),
        v2: Time(mk_ti()),
        v3: Time(mk_ti()),
        v4: Time(mk_ti()),
        v5: Time(mk_ti()),
        v6: Time(mk_ti()),
        v7: Time(mk_ti()),
    });
    drive(HostOptTime {
        v0: Some(Time(mk_ti())),
        v1: None,
        v2: None,
        v3: None,
        v4: None,
        v5: None,
        v6: None,
        v7: None,
    });
    drive(HostNicheU32 {
        v0: Some(NicheU32Eq2::A {
            a: 1,
            b: 2,
            c: String::new(),
            d: String::new(),
            e: vec![1],
        }),
        v1: None,
        v2: Some(NicheU32Eq2::B {
            x: 1,
            y: 2,
            z: String::new(),
            w: String::new(),
            v: vec![1],
        }),
        v3: None,
        v4: None,
        v5: None,
        v6: None,
        v7: None,
    });
    drive(HostOptF64 {
        v0: Some(1.0),
        v1: None,
        v2: Some(2.0),
        v3: None,
        v4: Some(3.0),
        v5: None,
        v6: Some(4.0),
        v7: None,
    });
    drive(HostNicheBool8Col {
        v0: Some(NicheBoolAt8Col {
            a: 1,
            flag: true,
            pad: [0; 3],
        }),
        v1: None,
        v2: None,
        v3: None,
        v4: None,
        v5: None,
        v6: None,
        v7: None,
    });
    drive(HostNicheU640 {
        v0: Some(NicheU64At0 {
            nz: NonZeroU64::new(1).unwrap(),
            pad: [0; 3],
        }),
        v1: None,
        v2: None,
        v3: None,
        v4: None,
        v5: None,
        v6: None,
        v7: None,
    });
    let mk_t = || StakeDiscountTiers {
        tiers: vec![TierElem {
            a: 1,
            b: 2,
            c: String::new(),
            d: String::new(),
        }],
    };
    drive(HostTiers {
        v0: mk_t(),
        v1: mk_t(),
        v2: mk_t(),
        v3: mk_t(),
        v4: mk_t(),
        v5: mk_t(),
        v6: mk_t(),
        v7: mk_t(),
    });
    drive(HostRField {
        v0: RField::C { i: 1, a: 2 },
        v1: RField::B,
        v2: RField::C { i: 1, a: 2 },
        v3: RField::B,
        v4: RField::C { i: 1, a: 2 },
        v5: RField::B,
        v6: RField::C { i: 1, a: 2 },
        v7: RField::B,
    });
    let mk_cm = || ChainMempool {
        latest_block: None,
        pad_to_378: [0; 0x378 - std::mem::size_of::<Option<NicheU32Eq2>>()],
        mempool: OutMempool { p: [1; 5] },
        bucket_guard: OutBucket { p: [2; 5] },
    };
    drive(HostChainMempool {
        v0: mk_cm(),
        v1: mk_cm(),
        v2: mk_cm(),
        v3: mk_cm(),
        v4: mk_cm(),
        v5: mk_cm(),
        v6: mk_cm(),
        v7: mk_cm(),
    });
    drive(HostMode3 {
        v0: Mode3::Disabled,
        v1: Mode3::ReduceOnly,
        v2: Mode3::Enabled,
        v3: Mode3::Disabled,
        v4: Mode3::ReduceOnly,
        v5: Mode3::Enabled,
        v6: Mode3::Disabled,
        v7: Mode3::ReduceOnly,
    });
    drive(HostBoolPdl {
        v0: true,
        v1: false,
        v2: true,
        v3: false,
        v4: true,
        v5: false,
        v6: true,
        v7: false,
    });
    let mk_h = |m, hl| HilConfig {
        m,
        half_life: hl,
        max_slippage: 0.1,
        max_n_depositors: 100,
    };
    drive(HostHil {
        v0: mk_h(HilMode::E, Some(1.0)),
        v1: mk_h(HilMode::X, None),
        v2: mk_h(HilMode::D, Some(2.0)),
        v3: mk_h(HilMode::E, None),
        v4: mk_h(HilMode::X, Some(3.0)),
        v5: mk_h(HilMode::D, None),
        v6: mk_h(HilMode::E, Some(4.0)),
        v7: mk_h(HilMode::X, None),
    });
    drive(String::from("hi"));
    drive(42u64);
    drive(3.14f64);
}

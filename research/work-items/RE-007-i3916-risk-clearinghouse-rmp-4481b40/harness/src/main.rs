// MIT. Clean-room harness for node #115 risk Clearinghouse MessagePack Serialize (Part of #3916).
// Covers both rmp_serde::Serializer writers observed in artifacts/node/115/hl-node:
//   - 0x4481380 (1,978 B): Serializer<Vec<u8>, DefaultConfig>
//   - 0x4481b40 (1,582 B): Serializer<&mut FallibleWriter<Vec<u8>>, DefaultConfig> (to_vec / to_vec_named)
#![forbid(unsafe_code)]

use serde::{Serialize, Serializer};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::mem::offset_of;
use std::num::NonZeroU64;

pub enum PerpMeta {
    A([u64; 11]),
    B([u64; 11]),
}
impl Serialize for PerpMeta {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let p = black_box(self);
        match p {
            PerpMeta::A(a) => black_box(a[0]).serialize(s),
            PerpMeta::B(a) => black_box(a[1]).serialize(s),
        }
    }
}

pub enum UserToState {
    A([u64; 8]),
    B([u64; 8]),
}
impl Serialize for UserToState {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_user_to_state(s, self)
    }
}
#[inline(never)]
fn serialize_user_to_state<S: Serializer>(s: S, v: &UserToState) -> Result<S::Ok, S::Error> {
    let p = black_box(v);
    match p {
        UserToState::A(a) => black_box(a[0]).serialize(s),
        UserToState::B(a) => black_box(a[1]).serialize(s),
    }
}

pub enum UserToData {
    A([u64; 8]),
    B([u64; 8]),
}
impl Serialize for UserToData {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_user_to_data(s, self)
    }
}
#[inline(never)]
fn serialize_user_to_data<S: Serializer>(s: S, v: &UserToData) -> Result<S::Ok, S::Error> {
    let p = black_box(v);
    match p {
        UserToData::A(a) => black_box(a[2]).serialize(s),
        UserToData::B(a) => black_box(a[3]).serialize(s),
    }
}

#[derive(Serialize)]
pub struct OpenOrderTracker {
    pub user_to_data: UserToData,
}

pub struct AssetToOiSzi {
    _tag: NonZeroU64,
    _pad: [u64; 3],
}
impl Serialize for AssetToOiSzi {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let p = black_box(self);
        black_box(p._tag).get().serialize(s)
    }
}

pub struct UserSet {
    _inner: BTreeSet<[u8; 20]>,
}
impl Serialize for UserSet {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(&self._inner)
    }
}

#[derive(Serialize)]
pub struct UserStates {
    pub user_to_state: UserToState,
    pub users_with_positions: UserSet,
    pub check_all_users_for_liquidatables: bool,
    pub asset_to_oi_szi: AssetToOiSzi,
    pub open_order_tracker: OpenOrderTracker,
    pub ar: UserSet,
}

pub enum Oracle {
    A([u64; 53]),
    B([u64; 53]),
}
impl Serialize for Oracle {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let p = black_box(self);
        match p {
            Oracle::A(a) => black_box(a[0]).serialize(s),
            Oracle::B(a) => black_box(a[1]).serialize(s),
        }
    }
}

pub enum DailyVlms {
    Small(Vec<(u32, u64)>),
    Large(BTreeMap<u32, u64>),
}
impl Serialize for DailyVlms {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let p = black_box(self);
        match p {
            DailyVlms::Small(v) => v.serialize(s),
            DailyVlms::Large(m) => m.serialize(s),
        }
    }
}

pub enum AssetMap {
    Small(Vec<(u64, u64)>),
    Large(BTreeMap<u64, u64>),
}
impl Serialize for AssetMap {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let p = black_box(self);
        match p {
            AssetMap::Small(v) => v.serialize(s),
            AssetMap::Large(m) => m.serialize(s),
        }
    }
}

pub enum Moh {
    Main([u64; 37]),
    Other([u64; 37]),
}
impl Serialize for Moh {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let p = black_box(self);
        match p {
            Moh::Main(a) => a[0].serialize(s),
            Moh::Other(a) => a[1].serialize(s),
        }
    }
}

#[derive(Serialize, Clone, Copy)]
pub struct Ntl(pub u64);

#[derive(Serialize, Clone, Copy)]
pub struct FeeNtl(pub u64);

pub struct HaltedAssets {
    _inner: BTreeSet<u32>,
}
impl Serialize for HaltedAssets {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(&self._inner)
    }
}

#[derive(Clone, Copy)]
pub struct UsdcNtlScale(pub f64);
impl Serialize for UsdcNtlScale {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        (self.0, 0u64).serialize(s)
    }
}

#[derive(Clone, Copy)]
pub struct Time(pub [u32; 3]);
impl Serialize for Time {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let p = black_box(self);
        black_box(p.0).serialize(s)
    }
}

#[derive(Serialize)]
pub struct Clearinghouse {
    pub meta: PerpMeta,
    pub user_states: UserStates,
    pub oracle: Oracle,
    pub total_net_deposit: Cell<i64>,
    pub total_non_bridge_deposit: Cell<u64>,
    pub perform_auto_deleveraging: bool,
    pub adl_shortfall_remaining: Ntl,
    pub bridge2_withdraw_fee: FeeNtl,
    pub daily_exchange_scaled_and_raw_vlms: DailyVlms,
    pub halted_assets: HaltedAssets,
    pub override_max_signed_distances_from_oracle: AssetMap,
    pub max_withdraw_leverage: u8,
    pub last_set_global_time: Time,
    pub lnsgt: Time,
    pub usdc_ntl_scale: UsdcNtlScale,
    pub isolated_external: AssetMap,
    pub isolated_oracle: AssetMap,
    pub moh: Moh,
    pub znfn: Ntl,
}

// Auxiliary sibling structs supply additional serialize_field call sites matching node #115's
// multi-struct crate graph so bool and FeeNtl keys are passed rather than constant-propagated.
#[derive(Serialize)]
pub struct AuxW1A {
    pub p1: PerpMeta,
    pub p2: PerpMeta,
    pub p3: PerpMeta,
    pub p4: PerpMeta,
    pub p5: PerpMeta,
    pub p6: PerpMeta,
    pub b1: bool,
    pub b2: bool,
    pub f1: FeeNtl,
    pub f2: FeeNtl,
}

#[derive(Serialize)]
pub struct AuxW1B {
    pub p1: PerpMeta,
    pub p2: PerpMeta,
    pub p3: PerpMeta,
    pub p4: PerpMeta,
    pub p5: PerpMeta,
    pub p6: PerpMeta,
    pub b3: bool,
    pub b4: bool,
    pub f3: FeeNtl,
    pub f4: FeeNtl,
}

#[derive(Serialize)]
pub struct AuxW2 {
    pub p1: PerpMeta,
    pub p2: PerpMeta,
    pub p3: PerpMeta,
    pub p4: PerpMeta,
    pub p5: PerpMeta,
    pub p6: PerpMeta,
    pub b1: bool,
    pub b2: bool,
}

const _: () = {
    assert!(offset_of!(Clearinghouse, meta) == 0x000);
    assert!(offset_of!(Clearinghouse, user_states) == 0x060);
    assert!(offset_of!(Clearinghouse, user_states.user_to_state) == 0x060);
    assert!(offset_of!(Clearinghouse, user_states.open_order_tracker) == 0x0a8);
    assert!(offset_of!(Clearinghouse, user_states.asset_to_oi_szi) == 0x0f0);
    assert!(offset_of!(Clearinghouse, user_states.users_with_positions) == 0x110);
    assert!(offset_of!(Clearinghouse, user_states.ar) == 0x128);
    assert!(offset_of!(Clearinghouse, user_states.check_all_users_for_liquidatables) == 0x140);
    assert!(offset_of!(Clearinghouse, oracle) == 0x148);
    assert!(offset_of!(Clearinghouse, daily_exchange_scaled_and_raw_vlms) == 0x2f8);
    assert!(offset_of!(Clearinghouse, override_max_signed_distances_from_oracle) == 0x318);
    assert!(offset_of!(Clearinghouse, isolated_external) == 0x338);
    assert!(offset_of!(Clearinghouse, isolated_oracle) == 0x358);
    assert!(offset_of!(Clearinghouse, moh) == 0x378);
    assert!(offset_of!(Clearinghouse, total_net_deposit) == 0x4a8);
    assert!(offset_of!(Clearinghouse, total_non_bridge_deposit) == 0x4b0);
    assert!(offset_of!(Clearinghouse, adl_shortfall_remaining) == 0x4b8);
    assert!(offset_of!(Clearinghouse, bridge2_withdraw_fee) == 0x4c0);
    assert!(offset_of!(Clearinghouse, halted_assets) == 0x4c8);
    assert!(offset_of!(Clearinghouse, usdc_ntl_scale) == 0x4e0);
    assert!(offset_of!(Clearinghouse, znfn) == 0x4e8);
    assert!(offset_of!(Clearinghouse, last_set_global_time) == 0x4f0);
    assert!(offset_of!(Clearinghouse, lnsgt) == 0x4fc);
    assert!(offset_of!(Clearinghouse, perform_auto_deleveraging) == 0x508);
    assert!(offset_of!(Clearinghouse, max_withdraw_leverage) == 0x509);
    assert!(std::mem::size_of::<Clearinghouse>() == 0x510);
};

#[inline(never)]
fn ser_w1_named(ch: &Clearinghouse) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(ch)
}

#[inline(never)]
fn ser_w1_compact(ch: &Clearinghouse) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(ch)
}

#[inline(never)]
fn ser_w2_a(
    ch: &Clearinghouse,
    se: &mut rmp_serde::Serializer<Vec<u8>>,
) -> Result<(), rmp_serde::encode::Error> {
    ch.serialize(se)
}

#[inline(never)]
fn ser_w2_b(
    ch: &Clearinghouse,
    se: &mut rmp_serde::Serializer<Vec<u8>>,
) -> Result<(), rmp_serde::encode::Error> {
    ch.serialize(se)
}

fn main() {
    let nz = NonZeroU64::new(1).unwrap();
    let ch = Clearinghouse {
        meta: PerpMeta::A([0; 11]),
        user_states: UserStates {
            user_to_state: UserToState::A([0; 8]),
            users_with_positions: UserSet {
                _inner: BTreeSet::new(),
            },
            check_all_users_for_liquidatables: false,
            asset_to_oi_szi: AssetToOiSzi {
                _tag: nz,
                _pad: [0; 3],
            },
            open_order_tracker: OpenOrderTracker {
                user_to_data: UserToData::A([0; 8]),
            },
            ar: UserSet {
                _inner: BTreeSet::new(),
            },
        },
        oracle: Oracle::A([0; 53]),
        total_net_deposit: Cell::new(0),
        total_non_bridge_deposit: Cell::new(0),
        perform_auto_deleveraging: false,
        adl_shortfall_remaining: Ntl(0),
        bridge2_withdraw_fee: FeeNtl(0),
        daily_exchange_scaled_and_raw_vlms: DailyVlms::Small(Vec::new()),
        halted_assets: HaltedAssets {
            _inner: BTreeSet::new(),
        },
        override_max_signed_distances_from_oracle: AssetMap::Small(Vec::new()),
        max_withdraw_leverage: 0,
        last_set_global_time: Time([0; 3]),
        lnsgt: Time([0; 3]),
        usdc_ntl_scale: UsdcNtlScale(1.0),
        isolated_external: AssetMap::Small(Vec::new()),
        isolated_oracle: AssetMap::Small(Vec::new()),
        moh: Moh::Main([0; 37]),
        znfn: Ntl(0),
    };
    let a1 = AuxW1A {
        p1: PerpMeta::A([0; 11]),
        p2: PerpMeta::A([0; 11]),
        p3: PerpMeta::A([0; 11]),
        p4: PerpMeta::A([0; 11]),
        p5: PerpMeta::A([0; 11]),
        p6: PerpMeta::A([0; 11]),
        b1: false,
        b2: true,
        f1: FeeNtl(1),
        f2: FeeNtl(2),
    };
    let a2 = AuxW1B {
        p1: PerpMeta::A([0; 11]),
        p2: PerpMeta::A([0; 11]),
        p3: PerpMeta::A([0; 11]),
        p4: PerpMeta::A([0; 11]),
        p5: PerpMeta::A([0; 11]),
        p6: PerpMeta::A([0; 11]),
        b3: false,
        b4: true,
        f3: FeeNtl(3),
        f4: FeeNtl(4),
    };
    let aw2 = AuxW2 {
        p1: PerpMeta::A([0; 11]),
        p2: PerpMeta::A([0; 11]),
        p3: PerpMeta::A([0; 11]),
        p4: PerpMeta::A([0; 11]),
        p5: PerpMeta::A([0; 11]),
        p6: PerpMeta::A([0; 11]),
        b1: false,
        b2: true,
    };
    let _ = black_box(ser_w1_named(black_box(&ch)));
    let _ = black_box(ser_w1_compact(black_box(&ch)));
    let _ = black_box(rmp_serde::to_vec_named(black_box(&a1)));
    let _ = black_box(rmp_serde::to_vec(black_box(&a1)));
    let _ = black_box(rmp_serde::to_vec_named(black_box(&a2)));
    let _ = black_box(rmp_serde::to_vec(black_box(&a2)));
    let mut se = rmp_serde::Serializer::new(Vec::<u8>::new());
    let _ = black_box(ser_w2_a(black_box(&ch), black_box(&mut se)));
    let _ = black_box(ser_w2_b(black_box(&ch), black_box(&mut se)));
    let _ = black_box(aw2.serialize(black_box(&mut se)));
    black_box(
        <Clearinghouse as Serialize>::serialize::<&mut rmp_serde::Serializer<Vec<u8>>>
            as *const (),
    );
    black_box(
        <UsdcNtlScale as Serialize>::serialize::<&mut rmp_serde::Serializer<Vec<u8>>> as *const (),
    );
    let scales = vec![UsdcNtlScale(1.0), UsdcNtlScale(2.0)];
    let _ = black_box(scales.serialize(black_box(&mut se)));
}

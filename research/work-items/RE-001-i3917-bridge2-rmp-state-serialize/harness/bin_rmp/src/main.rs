#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

/// Bulk `rmp_serde` instantiations keeping `rmp::encode::write_str` in its own CGU
/// (matching the multi-CGU ThinLTO partitioning of `hl-node` #115).
mod bulk {
    use serde::Serialize;
    use std::collections::BTreeMap;
    use std::hint::black_box;

    macro_rules! mk {
        ($($T:ident { $($f:ident : $ty:ty),* })*) => {
            $(
                #[derive(Serialize, Default, Clone)]
                pub struct $T { $(pub $f: $ty),* }
            )*
            #[inline(never)]
            pub fn run_all() {
                $(
                    let v = vec![$T::default()];
                    let _ = black_box(rmp_serde::to_vec(black_box(&v)));
                    let _ = black_box(rmp_serde::to_vec_named(black_box(&v)));
                    let mut m = BTreeMap::new();
                    m.insert(1u64, $T::default());
                    let _ = black_box(rmp_serde::to_vec(black_box(&m)));
                    let _ = black_box(rmp_serde::to_vec_named(black_box(&m)));
                )*
            }
        };
    }

    mk! {
        B01 { a: u64, b: String }
        B02 { a: u32, b: Vec<u64> }
        B03 { a: Option<u64>, b: bool, c: String }
        B04 { a: i64, b: u8, c: Vec<String> }
        B05 { a: u16, b: Option<String> }
        B06 { a: (u64, u64), b: String }
        B07 { a: Vec<(u64, String)>, b: u32 }
        B08 { a: BTreeMap<String, u64>, b: u64 }
        B09 { a: [u8; 20], b: u64 }
        B10 { a: Option<Vec<u64>>, b: i32 }
        B11 { a: u128, b: String, c: u64 }
        B12 { a: f64, b: Vec<u128>, c: bool }
        B13 { a: Vec<[u8; 32]>, b: String }
        B14 { a: BTreeMap<u64, String>, b: Vec<u32> }
        B15 { a: (String, u64, u32), b: Option<u128> }
        B16 { a: Vec<u16>, b: BTreeMap<String, Vec<u64>> }
    }
}

mod bridge_mod {
    use hybrid_lib::{DurationDerived, DurationOutlined, HybridMap};
    use serde::ser::{SerializeStruct, Serializer};
    use serde::Serialize;
    use std::hint::black_box;

    macro_rules! mk_opaque {
        ($name:ident, $sz:expr) => {
            #[repr(C)]
            pub struct $name([u8; $sz]);
            impl Serialize for $name {
                #[inline(never)]
                fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                    if black_box((self as *const Self) as usize) == 0 {
                        return Err(serde::ser::Error::custom("e"));
                    }
                    s.serialize_u8(self.0[0])
                }
            }
        };
    }

    macro_rules! mk_k2s {
        ($name:ident, $sz:expr) => {
            #[repr(C)]
            pub struct $name([u8; $sz]);
            impl $name {
                #[inline(never)]
                fn ser_swapped<S: Serializer>(s: S, me: &Self) -> Result<S::Ok, S::Error> {
                    if black_box((me as *const Self) as usize) == 0 {
                        return Err(serde::ser::Error::custom("e"));
                    }
                    s.serialize_u8(me.0[0])
                }
            }
            impl Serialize for $name {
                #[inline(always)]
                fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                    Self::ser_swapped(s, self)
                }
            }
        };
    }

    mk_opaque!(OpaqueF14, 0x18);
    mk_opaque!(OpaqueDepositVotes, 0x48);
    mk_k2s!(OpaqueDvp, 0x20);
    mk_opaque!(OpaqueWdSigs, 0x38);
    mk_opaque!(OpaqueWdFinVotes, 0x38);
    mk_opaque!(OpaqueValsetSigs, 0x38);
    mk_opaque!(OpaqueValsetFinVotes, 0x38);
    mk_opaque!(OpaqueDvs, 0x20);
    mk_opaque!(OpaqueLfd, 0x0c);
    mk_opaque!(DepositK, 0x20);
    mk_opaque!(DepositV, 0x48);
    mk_opaque!(WdTimeK, 0x20);
    mk_opaque!(WdTimeV, 0x10);

    #[repr(transparent)]
    #[derive(Clone, Copy)]
    pub struct BlockNum(pub u64);

    impl Serialize for BlockNum {
        #[inline]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u64(self.0)
        }
    }

    pub struct SharePrimitives {
        pub x1: u64,
        pub x2: u64,
        pub z1: u32,
        pub z2: u32,
        pub z3: u32,
        pub z4: u32,
        pub f1: f64,
        pub f2: f64,
        pub d1: DurationOutlined,
        pub d2: DurationOutlined,
    }

    impl Serialize for SharePrimitives {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut st = s.serialize_struct("SP", 10)?;
            st.serialize_field("x1", &self.x1)?;
            st.serialize_field("x2", &self.x2)?;
            st.serialize_field("z1", &self.z1)?;
            st.serialize_field("z2", &self.z2)?;
            st.serialize_field("z3", &self.z3)?;
            st.serialize_field("z4", &self.z4)?;
            st.serialize_field("f1", &self.f1)?;
            st.serialize_field("f2", &self.f2)?;
            st.serialize_field("d1", &self.d1)?;
            st.serialize_field("d2", &self.d2)?;
            st.end()
        }
    }

    macro_rules! mk_bridge2 {
        ($name:ident, $dvpd:ty, $lp:ty) => {
            #[repr(C)]
            pub struct $name {
                pub f14: OpaqueF14,                                     // +0x000
                pub eth_id_to_deposit_votes: OpaqueDepositVotes,        // +0x018
                pub dvp: OpaqueDvp,                                     // +0x060
                pub withdrawal_signatures: OpaqueWdSigs,                // +0x080
                pub withdrawal_finalized_votes: OpaqueWdFinVotes,       // +0x0b8
                pub validator_set_signatures: OpaqueValsetSigs,         // +0x0f0
                pub validator_set_finalized_votes: OpaqueValsetFinVotes,// +0x128
                pub finished_deposits_data: HybridMap<DepositK, DepositV>, // +0x160 (stride 0x68)
                pub dvs: OpaqueDvs,                                     // +0x180
                pub finished_withdrawal_to_time: HybridMap<WdTimeK, WdTimeV>, // +0x1a0 (stride 0x30)
                pub dvpd: $dvpd,                                        // +0x1c0
                pub bal: u64,                                           // +0x1c8
                pub last_pruned_deposit_block_number: $lp,              // +0x1d0
                pub lfd: OpaqueLfd,                                     // +0x1d8
                pub oaw: u32,                                           // +0x1e4
            }

            impl Serialize for $name {
                #[inline(never)]
                fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                    let mut st = s.serialize_struct("Bridge2", 15)?;
                    st.serialize_field("eth_id_to_deposit_votes", &self.eth_id_to_deposit_votes)?;
                    st.serialize_field("finished_deposits_data", &self.finished_deposits_data)?;
                    st.serialize_field("dvp", &self.dvp)?;
                    st.serialize_field("dvpd", &self.dvpd)?;
                    st.serialize_field("dvs", &self.dvs)?;
                    st.serialize_field("lfd", &self.lfd)?;
                    st.serialize_field("withdrawal_signatures", &self.withdrawal_signatures)?;
                    st.serialize_field("withdrawal_finalized_votes", &self.withdrawal_finalized_votes)?;
                    st.serialize_field("finished_withdrawal_to_time", &self.finished_withdrawal_to_time)?;
                    st.serialize_field("validator_set_signatures", &self.validator_set_signatures)?;
                    st.serialize_field("validator_set_finalized_votes", &self.validator_set_finalized_votes)?;
                    st.serialize_field("bal", &self.bal)?;
                    st.serialize_field("last_pruned_deposit_block_number", &self.last_pruned_deposit_block_number)?;
                    st.serialize_field("oaw", &self.oaw)?;
                    st.serialize_field("f14", &self.f14)?;
                    st.end()
                }
            }
        };
    }

    mk_bridge2!(Bridge2_44d2370, DurationOutlined, BlockNum);
    mk_bridge2!(Bridge2_5afb950, DurationDerived, BlockNum);
    mk_bridge2!(Bridge2_291e600, DurationDerived, u64);

    #[inline(never)]
    fn pin_field<S: SerializeStruct, T: Serialize>() {
        let f: fn(&mut S, &'static str, &T) -> Result<(), S::Error> = S::serialize_field::<T>;
        black_box(f);
    }

    #[inline(never)]
    pub fn run_bridge(
        a: Option<&Bridge2_44d2370>,
        b: Option<&Bridge2_5afb950>,
        c: Option<&Bridge2_291e600>,
    ) {
        let mut buf = Vec::new();
        let mut ser = rmp_serde::Serializer::new(&mut buf).with_struct_map();
        if let Ok(mut st) = ser.serialize_struct("SP", 10) {
            fn take_fields<S: SerializeStruct>(_: &mut S) {
                pin_field::<S, u32>();
                pin_field::<S, u64>();
                pin_field::<S, f64>();
                pin_field::<S, DurationOutlined>();
                pin_field::<S, DurationDerived>();
            }
            take_fields(&mut st);
            let _ = st.end();
        }
        black_box(buf);
        let sp = SharePrimitives {
            x1: 1,
            x2: 2,
            z1: 3,
            z2: 4,
            z3: 5,
            z4: 6,
            f1: 1.0,
            f2: 2.0,
            d1: DurationOutlined(1.0),
            d2: DurationOutlined(2.0),
        };
        let _ = black_box(rmp_serde::to_vec_named(black_box(&sp)));
        if let Some(a) = a {
            let _ = black_box(rmp_serde::to_vec_named(black_box(a)));
            let _ = black_box(rmp_serde::to_vec(black_box(a)));
        }
        if let Some(b) = b {
            let _ = black_box(rmp_serde::to_vec_named(black_box(b)));
            let _ = black_box(rmp_serde::to_vec(black_box(b)));
        }
        if let Some(c) = c {
            let _ = black_box(rmp_serde::to_vec_named(black_box(c)));
            let _ = black_box(rmp_serde::to_vec(black_box(c)));
        }
    }
}

fn main() {
    bulk::run_all();
    bridge_mod::run_bridge(black_box(None), black_box(None), black_box(None));
}

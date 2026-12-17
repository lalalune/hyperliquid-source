#![forbid(unsafe_code)]
#![allow(dead_code, non_snake_case)]

//! Clean-room Rust reconstruction of 12 first-party Node #115 `fees` (#3913)
//! `rmp_serde` `SerializeStruct` serializers (+5,971 B across 8 struct/field shapes):
//!
//! 1. `StakingDiscountTiers` (`stake_discount_tiers` field + 1-field struct `tiers`):
//!    `272 B x 3` (`0x282f6f0`, `0x37bcaa0`, `0x5679010`)
//! 2. `MmTier` (CGU2 `ser_ser_f64` variant, 2 hoisted `f64` fields): `312 B x 1` (`0x36a3760`)
//! 3. `StakingDiscountTier` (CGU1 `write_f64` variant, 2 unhoisted `f64` fields):
//!    `255 B x 1` (`0x2766080`)
//! 4. `StakingDiscountTier` (CGU2 `ser_ser_f64` variant, 2 unhoisted `f64` fields):
//!    `302 B x 1` (`0x36a5100`)
//! 5. `VipTier` (CGU2 `ser_ser_f64` variant, 3 fields incl. `FeeRateMapSerde`):
//!    `458 B x 1` (`0x36a3bf0`)
//! 6. `FeeSchedule` (CGU1 `write_f64` + `Address` newtype variant, 8 fields + inlined `Tiers`):
//!    `900 B x 1` (`0x2765730`)
//! 7. `FeeSchedule` (CGU2 `ser_ser_f64` + `field_ref_ser` destination variant, 8 fields + inlined `Tiers`):
//!    `897 B x 1` (`0x36a44d0`)
//! 8. `UserFeeBucket` (6 skip-if-zero `u64` fields: `V`, `U`, `C`, `r`, `F`, `T`):
//!    `677 B x 3` (`0x28b8ca0`, `0x3c1e3a0`, `0x549b060`).

use std::hint::black_box;
use std::io;

#[repr(C)]
pub struct SerState<'a> {
    pub buf: &'a mut Vec<u8>,
    pub pad: [u8; 3],
    pub named: bool,
}

#[derive(Debug)]
pub enum ValueWriteError {
    InvalidMarkerWrite(io::Error),
    InvalidDataWrite(io::Error),
}

#[derive(Debug)]
pub enum RmpSerdeErr {
    InvalidValueWrite(ValueWriteError),
    UnknownLength,
    DepthLimitExceeded,
    ExtraUnit,
    Syntax(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Marker {
    FixPos(u8),
    U8,
    U16,
    U32,
    U64,
}

impl From<ValueWriteError> for RmpSerdeErr {
    #[inline]
    fn from(e: ValueWriteError) -> Self {
        Self::InvalidValueWrite(e)
    }
}

#[inline(never)]
fn write_map_len(ser: &mut SerState<'_>, len: u32) -> Result<Marker, ValueWriteError> {
    black_box((ser, len, 1u8));
    black_box(Ok(Marker::U32))
}

#[inline(never)]
fn write_array_len(ser: &mut SerState<'_>, len: u32) -> Result<Marker, ValueWriteError> {
    black_box((ser, len, 2u8));
    black_box(Ok(Marker::U32))
}

#[inline(never)]
fn write_str(ser: &mut SerState<'_>, s: &str) -> Result<(), ValueWriteError> {
    black_box((ser, s, 3u8));
    black_box(Ok(()))
}

#[inline(never)]
fn write_uint(ser: &mut SerState<'_>, v: u64) -> Result<Marker, ValueWriteError> {
    black_box((ser, v, 4u8));
    black_box(Ok(Marker::U64))
}

#[inline(never)]
fn write_f64(ser: &mut SerState<'_>, v: f64) -> Result<(), ValueWriteError> {
    black_box((ser, v, 5u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_ser_f64(ser: &mut SerState<'_>, v: f64) -> Result<(), RmpSerdeErr> {
    black_box((ser, v, 6u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_ref_ser<T>(field: &T, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    black_box((field, ser, 1u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_ser_ref<T>(ser: &mut SerState<'_>, field: &T) -> Result<(), RmpSerdeErr> {
    black_box((ser, field, 2u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_ref<T>(ser: &mut SerState<'_>, key: &str, field: &T) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, field, 7u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_u32(ser: &mut SerState<'_>, key: &str, v: u32) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 9u8));
    black_box(Ok(()))
}

#[inline(always)]
fn ser_key_vw(se: &mut SerState<'_>, key: &'static str) -> Result<(), ValueWriteError> {
    if !se.named {
        return Ok(());
    }
    write_str(se, key)
}

macro_rules! try_vw {
    ($e:expr, $lbl:lifetime) => {
        match $e {
            Ok(v) => v,
            Err(e) => break $lbl Err(e),
        }
    };
}

pub struct Compound<'a, 'b> {
    se: &'a mut SerState<'b>,
}

impl<'a, 'b> Compound<'a, 'b> {
    #[inline(always)]
    fn begin(se: &'a mut SerState<'b>, len: u32) -> Result<Self, RmpSerdeErr> {
        if se.named {
            write_map_len(se, len)?;
        } else {
            write_array_len(se, len)?;
        }
        Ok(Compound { se })
    }

    #[inline(always)]
    fn ser_key(&mut self, key: &'static str) -> Result<(), RmpSerdeErr> {
        if !self.se.named {
            return Ok(());
        }
        write_str(self.se, key)?;
        Ok(())
    }

    #[inline(always)]
    fn ser_key_cmp0(&mut self, key: &'static str) -> Result<(), RmpSerdeErr> {
        if self.se.named {
            write_str(self.se, key)?;
        }
        Ok(())
    }

    #[inline(always)]
    fn field_ref_ser<T>(&mut self, key: &'static str, val: &T) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_ref_ser(val, self.se)
    }

    #[inline(always)]
    fn field_ser_ref<T>(&mut self, key: &'static str, val: &T) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_ser_ref(self.se, val)
    }

    #[inline(always)]
    fn field_key_ref<T>(
        &mut self,
        key: &'static str,
        tag: &'static str,
        val: &T,
    ) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_key_ref(self.se, tag, val)
    }

    #[inline(always)]
    fn field_rates(&mut self, key: &'static str, rates: &[f64; 4]) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        let local = [rates[0], rates[1], rates[2], rates[3]];
        ser_key_ref(self.se, "FeeRateMapSerde", &local)
    }

    #[inline(always)]
    fn field_f64_rmp(&mut self, key: &'static str, val: f64) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_ser_f64(self.se, val)
    }

    #[inline(always)]
    fn field_f64_ref_rmp(&mut self, key: &'static str, val: &f64) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_ser_f64(self.se, *val)
    }

    #[inline(always)]
    fn end(self) -> Result<(), RmpSerdeErr> {
        Ok(())
    }
}

// =========================================================================
// Family 1 (272 B x 3): StakingDiscountTiers (0x282f6f0, 0x37bcaa0, 0x5679010)
// Internal fastcc sret function (no trailing `mov rax, rbx`).
// =========================================================================
#[inline(never)]
fn ser_stake_discount_tiers_272(
    ser: &mut SerState<'_>,
    tiers: &[u8; 24],
) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str(ser, "stake_discount_tiers")?;
    }
    let mut st = Compound::begin(ser, 1)?;
    st.field_ser_ref("tiers", tiers)?;
    st.end()
}

// =========================================================================
// Family 2 (312 B x 1): MmTier CGU2 (0x36a3760)
// =========================================================================
#[repr(C)]
pub struct MmTier {
    pub maker_fraction_cutoff: f64,
    pub add: f64,
}

#[inline(never)]
pub fn ser_mm_tier_312(s: &MmTier, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 2)?;
    st.field_f64_rmp("maker_fraction_cutoff", s.maker_fraction_cutoff)?;
    st.field_f64_rmp("add", s.add)?;
    st.end()
}

// =========================================================================
// Family 3 (255 B x 1): StakingDiscountTier CGU1 (0x2766080)
// Family 4 (302 B x 1): StakingDiscountTier CGU2 (0x36a5100)
// =========================================================================
#[repr(C)]
pub struct StakingDiscountTier {
    pub boms: f64,
    pub discount: f64,
}

#[inline(never)]
pub fn ser_staking_discount_tier_255(
    s: &StakingDiscountTier,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let st = Compound::begin(ser, 2)?;
    let vw: Result<(), ValueWriteError> = 'vw: {
        try_vw!(ser_key_vw(st.se, "boms"), 'vw);
        try_vw!(write_f64(st.se, s.boms), 'vw);
        try_vw!(ser_key_vw(st.se, "discount"), 'vw);
        try_vw!(write_f64(st.se, s.discount), 'vw);
        Ok(())
    };
    vw?;
    st.end()
}

#[inline(never)]
pub fn ser_staking_discount_tier_302(
    s: &StakingDiscountTier,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 2)?;
    st.field_f64_ref_rmp("boms", &s.boms)?;
    st.field_f64_ref_rmp("discount", &s.discount)?;
    st.end()
}

// =========================================================================
// Family 5 (458 B x 1): VipTier CGU2 (0x36a3bf0)
// =========================================================================
#[repr(C)]
pub struct VipTier {
    pub rates: [f64; 4],
    pub ntl_cutoff: u64,
    pub staking_keep_frac_for_referrer: f64,
}

#[inline(never)]
pub fn ser_vip_tier_458(s: &VipTier, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 3)?;
    let vw: Result<(), ValueWriteError> = 'vw: {
        try_vw!(ser_key_vw(st.se, "ntl_cutoff"), 'vw);
        try_vw!(write_uint(st.se, s.ntl_cutoff), 'vw);
        Ok(())
    };
    vw?;
    st.field_rates("rates", &s.rates)?;
    st.field_f64_rmp(
        "staking_keep_frac_for_referrer",
        s.staking_keep_frac_for_referrer,
    )?;
    st.end()
}

// =========================================================================
// Family 6 (900 B x 1): FeeSchedule CGU1 (0x2765730)
// Family 7 (897 B x 1): FeeSchedule CGU2 (0x36a44d0)
// =========================================================================
#[repr(C)]
pub struct Tiers {
    pub vip: [u8; 0x18],
    pub mm: [u8; 0x18],
}

#[inline(always)]
fn ser_tiers_inline(s: &Tiers, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut t = Compound::begin(ser, 2)?;
    t.field_ser_ref("vip", &s.vip)?;
    t.field_ser_ref("mm", &s.mm)?;
    t.end()
}

#[inline(always)]
fn field_tiers_inline(st: &mut Compound<'_, '_>, tiers: &Tiers) -> Result<(), RmpSerdeErr> {
    st.ser_key_cmp0("tiers")?;
    ser_tiers_inline(tiers, st.se)
}

#[repr(C)]
pub struct FeeSchedule {
    pub tiers: Tiers,
    pub stake_discount_tiers: [u8; 0x18],
    pub extra_destination: [u8; 0x20],
    pub rates: [f64; 4],
    pub referral_discount: f64,
    pub referrer_keep: f64,
    pub destination: [u8; 20],
    pub weigh_spot_volume_double: u32,
}

#[inline(never)]
pub fn ser_fee_schedule_900(s: &FeeSchedule, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 8)?;
    st.field_rates("rates", &s.rates)?;
    field_tiers_inline(&mut st, &s.tiers)?;
    let vw: Result<(), ValueWriteError> = 'vw: {
        let v0 = s.referral_discount;
        try_vw!(ser_key_vw(st.se, "referral_discount"), 'vw);
        try_vw!(write_f64(st.se, v0), 'vw);
        let v1 = s.referrer_keep;
        try_vw!(ser_key_vw(st.se, "referrer_keep"), 'vw);
        try_vw!(write_f64(st.se, v1), 'vw);
        Ok(())
    };
    vw?;
    st.field_key_ref("destination", "Address", &s.destination)?;
    ser_ser_ref(st.se, &s.extra_destination)?;
    ser_ser_ref(st.se, &s.stake_discount_tiers)?;
    ser_key_u32(st.se, "weigh_spot_volume_double", s.weigh_spot_volume_double)?;
    st.end()
}

#[inline(never)]
pub fn ser_fee_schedule_897(s: &FeeSchedule, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 8)?;
    st.field_rates("rates", &s.rates)?;
    field_tiers_inline(&mut st, &s.tiers)?;
    st.field_f64_rmp("referral_discount", s.referral_discount)?;
    st.field_f64_rmp("referrer_keep", s.referrer_keep)?;
    st.field_ref_ser("destination", &s.destination)?;
    ser_ser_ref(st.se, &s.extra_destination)?;
    ser_ser_ref(st.se, &s.stake_discount_tiers)?;
    ser_key_u32(st.se, "weigh_spot_volume_double", s.weigh_spot_volume_double)?;
    st.end()
}

// =========================================================================
// Family 8 (677 B x 3): UserFeeBucket (0x28b8ca0, 0x3c1e3a0, 0x549b060)
// =========================================================================
#[repr(C)]
pub struct UserFeeBucket {
    pub v: u64,
    pub u: u64,
    pub c: u64,
    pub r: u64,
    pub f: u64,
    pub t: u64,
}

#[inline(never)]
pub fn ser_user_fee_bucket_677(
    s: &UserFeeBucket,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let v = s.v;
    let u = s.u;
    let mut len = (u != 0) as u32;
    len = len.wrapping_add((v != 0) as u32);
    let c = s.c;
    len = len.wrapping_add((c != 0) as u32);
    let r = s.r;
    len = len.wrapping_add((r != 0) as u32);
    let f = s.f;
    len = len.wrapping_add((f != 0) as u32);
    let t = s.t;
    len = len.wrapping_add((t != 0) as u32);
    let st = Compound::begin(ser, len)?;
    let vw: Result<(), ValueWriteError> = 'vw: {
        if v != 0 {
            try_vw!(ser_key_vw(st.se, "V"), 'vw);
            try_vw!(write_uint(st.se, v), 'vw);
        }
        if u != 0 {
            try_vw!(ser_key_vw(st.se, "U"), 'vw);
            try_vw!(write_uint(st.se, u), 'vw);
        }
        if c != 0 {
            try_vw!(ser_key_vw(st.se, "C"), 'vw);
            try_vw!(write_uint(st.se, c), 'vw);
        }
        if r != 0 {
            try_vw!(ser_key_vw(st.se, "r"), 'vw);
            try_vw!(write_uint(st.se, r), 'vw);
        }
        if f != 0 {
            if st.se.named {
                try_vw!(write_str(st.se, "F"), 'vw);
            }
            try_vw!(write_uint(st.se, f), 'vw);
        }
        if t != 0 {
            if st.se.named {
                try_vw!(write_str(st.se, "T"), 'vw);
            }
            try_vw!(write_uint(st.se, t), 'vw);
        }
        Ok(())
    };
    vw?;
    st.end()
}

/// Prevents intra-CGU constant propagation on single-use stub keys and retains
/// private internal-ABI serializer symbols.
pub fn _keep_stubs(
    ser: &mut SerState<'_>,
    k: &str,
    u3: u32,
    r32: &[f64; 4],
    r20: &[u8; 20],
    tiers: &[u8; 24],
) -> Result<(), RmpSerdeErr> {
    write_str(ser, k)?;
    ser_key_u32(ser, k, u3)?;
    ser_key_ref(ser, k, r32)?;
    ser_key_ref(ser, k, r20)?;
    ser_stake_discount_tiers_272(ser, tiers)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structs_layout_and_offsets() {
        assert_eq!(core::mem::size_of::<MmTier>(), 16);
        assert_eq!(core::mem::size_of::<StakingDiscountTier>(), 16);
        assert_eq!(core::mem::size_of::<VipTier>(), 48);
        assert_eq!(core::mem::size_of::<FeeSchedule>(), 176);
        assert_eq!(core::mem::size_of::<UserFeeBucket>(), 48);
        assert_eq!(core::mem::offset_of!(FeeSchedule, tiers), 0x00);
        assert_eq!(core::mem::offset_of!(FeeSchedule, stake_discount_tiers), 0x30);
        assert_eq!(core::mem::offset_of!(FeeSchedule, extra_destination), 0x48);
        assert_eq!(core::mem::offset_of!(FeeSchedule, rates), 0x68);
        assert_eq!(core::mem::offset_of!(FeeSchedule, referral_discount), 0x88);
        assert_eq!(core::mem::offset_of!(FeeSchedule, referrer_keep), 0x90);
        assert_eq!(core::mem::offset_of!(FeeSchedule, destination), 0x98);
        assert_eq!(core::mem::offset_of!(FeeSchedule, weigh_spot_volume_double), 0xac);
    }

    #[test]
    fn serializers_run_named_and_compact() {
        for named in [false, true] {
            let mut buf = Vec::new();
            let mut ser = SerState { buf: &mut buf, pad: [0; 3], named };
            assert!(ser_stake_discount_tiers_272(&mut ser, &[0; 24]).is_ok());
            assert!(ser_mm_tier_312(&MmTier { maker_fraction_cutoff: 0.01, add: -0.0001 }, &mut ser).is_ok());
            assert!(ser_staking_discount_tier_255(&StakingDiscountTier { boms: 100.0, discount: 0.05 }, &mut ser).is_ok());
            assert!(ser_staking_discount_tier_302(&StakingDiscountTier { boms: 100.0, discount: 0.05 }, &mut ser).is_ok());
            assert!(ser_vip_tier_458(&VipTier { rates: [0.00045, 0.00015, 0.0004, 0.0001], ntl_cutoff: 5_000_000, staking_keep_frac_for_referrer: 0.1 }, &mut ser).is_ok());
            let fs = FeeSchedule {
                tiers: Tiers { vip: [0; 0x18], mm: [0; 0x18] },
                stake_discount_tiers: [0; 0x18],
                extra_destination: [0; 0x20],
                rates: [0.00045, 0.00015, 0.0004, 0.0001],
                referral_discount: 0.04,
                referrer_keep: 0.1,
                destination: [0x11; 20],
                weigh_spot_volume_double: 1,
            };
            assert!(ser_fee_schedule_900(&fs, &mut ser).is_ok());
            assert!(ser_fee_schedule_897(&fs, &mut ser).is_ok());
            assert!(ser_user_fee_bucket_677(&UserFeeBucket { v: 1, u: 0, c: 2, r: 0, f: 3, t: 4 }, &mut ser).is_ok());
            assert!(ser_user_fee_bucket_677(&UserFeeBucket { v: 0, u: 0, c: 0, r: 0, f: 0, t: 0 }, &mut ser).is_ok());
        }
    }
}

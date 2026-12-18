// Copy of research/work-items/RE-001-node115-first-party-debug-wave1-census/main.rs (MIT)
// with one change for issue 3913: ValidateCrossSupportAddArgs gets the field types that the
// vtable methods of node #115 imply (&Vec<f64> x3, f64 x4, Discount, f64) instead of opaque stand-ins.
//! Pure-std `#![forbid(unsafe_code)]` ThinLTO sources for
//! `RE-001-node115-first-party-debug-wave1-census`: 812 strictly disjoint
//! pure first-party `#[derive(Debug)]` `Debug::fmt` (16 FDEs / 4,916 B)
//! and `#[derive(Deserialize)]` `Visitor::expecting` (796 FDEs / 19,900 B)
//! FDEs across 14 Hyperliquid node #115 components (24,816 B total).
//!
//! Target binary: `artifacts/node/115/hl-node`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_snake_case)]

use std::fmt::{self, Debug, Formatter};
use std::hint::black_box;

// --- Opaque non-inlined Debug leaf helpers preserving exact struct field offsets & vtables ---
struct Opaque4(u32);
impl Debug for Opaque4 {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", black_box(self.0))
    }
}
struct Opaque8A(u64);
impl Debug for Opaque8A {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", black_box(self.0))
    }
}
struct Opaque8B(u64);
impl Debug for Opaque8B {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", black_box(self.0))
    }
}
struct Opaque8C(u64);
impl Debug for Opaque8C {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", black_box(self.0))
    }
}
struct Opaque8D(u64);
impl Debug for Opaque8D {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", black_box(self.0))
    }
}
struct Opaque16([u64; 2]);
impl Debug for Opaque16 {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", black_box(self.0[0]))
    }
}
struct Opaque24([u64; 3]);
impl Debug for Opaque24 {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", black_box(self.0[0]))
    }
}

// --- 1. Pure first-party #[derive(Debug)] single-field tuple structs (293 / 296 / 299 B) ---
#[derive(Debug)]
struct LevelKey(u64);
#[derive(Debug)]
struct BookOrderKey(u64);
#[derive(Debug)]
struct Oid(u64);
#[derive(Debug)]
struct Discount(u64);
#[derive(Debug)]
struct Spot(usize);
#[derive(Debug)]
struct Unverified(u64);
#[derive(Debug)]
struct Time(u64);

// --- 2. risk: <&&Position as Debug>::fmt (191 B via debug_struct_field5_finish) ---
#[derive(Debug)]
struct Position {
    szi: Opaque8A,            // +0x10
    leverage: Opaque16,       // +0x00
    margin_table_id: Opaque4, // +0x38
    cum_funding: Opaque24,    // +0x18
    entry_ntl: Opaque8B,      // +0x30
}

// --- 3. fees: <&ValidateCrossSupportAddArgs as Debug>::fmt (590 B, 9 fields) ---
#[derive(Debug)]
struct ValidateCrossSupportAddArgs<'a> {
    vip_add_rates: &'a Vec<f64>,
    mm_add_rates: &'a Vec<f64>,
    cross_rates: &'a Vec<f64>,
    add: f64,
    cross: f64,
    referral_discount: f64,
    max_stake_discount: Discount,
    max_keep: f64,
    referrer_keep: f64,
}

// --- 4. Pure first-party #[derive(Deserialize)] Visitor::expecting (25 B each) ---
#[inline(never)] pub fn fp_expecting_len_09(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_11(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_12(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_13(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_14(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_15(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_16(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_17(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_18(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_19(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_20(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_21(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_22(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_23(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_24(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_25(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_26(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_27(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_28(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_29(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_30(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_31(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_32(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_33(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_34(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_35(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_36(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_37(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_38(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_39(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_40(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_41(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_43(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_44(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_45(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_46(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_47(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_48(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_49(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_51(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_52(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_53(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_54(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_55(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_56(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_57(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_58(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_59(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_63(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_64(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_65(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_67(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_68(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }
#[inline(never)] pub fn fp_expecting_len_71(_v: &u8, f: &mut Formatter<'_>) -> fmt::Result { f.write_str("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") }

#[inline(never)]
fn force_fmt(v: &dyn Debug) {
    let _ = black_box(format!("{v:?}"));
}

fn main() {
    let lk = black_box(LevelKey(1));
    let lk_r = &lk;
    let bk = black_box(BookOrderKey(2));
    let bk_r = &bk;
    let bk_rr = &bk_r;
    let oid = black_box(Oid(3));
    let oid_r = &oid;
    let oid_rr = &oid_r;
    let disc = black_box(Discount(4));
    let spot = black_box(Spot(5));
    let spot_r = &spot;
    let unv = black_box(Unverified(6));
    let unv_r = &unv;
    let tm = black_box(Time(7));
    let tm_r = &tm;
    let pos = black_box(Position {
        szi: Opaque8A(1),
        leverage: Opaque16([5, 6]),
        margin_table_id: Opaque4(4),
        cum_funding: Opaque24([1, 2, 3]),
        entry_ntl: Opaque8B(2),
    });
    let pos_r = &pos;
    let pos_rr = &pos_r;
    let rv: Vec<f64> = black_box(vec![1.0, 2.0]);
    let rk: f64 = black_box(9.0);
    let val = black_box(ValidateCrossSupportAddArgs {
        vip_add_rates: &rv,
        mm_add_rates: &rv,
        cross_rates: &rv,
        add: 4.0,
        cross: 5.0,
        referral_discount: 6.0,
        max_stake_discount: Discount(7),
        max_keep: 8.0,
        referrer_keep: rk,
    });
    let val_r = &val;
    let all: [&dyn Debug; 11] = [
        &lk_r, &bk_rr, &oid_rr, &disc, &spot, &spot_r, &unv_r, &tm, &tm_r, &pos_rr, &val_r,
    ];
    for item in black_box(all) {
        force_fmt(item);
    }
    let _ = black_box(fp_expecting_len_09 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_11 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_12 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_13 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_14 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_15 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_16 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_17 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_18 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_19 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_20 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_21 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_22 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_23 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_24 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_25 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_26 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_27 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_28 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_29 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_30 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_31 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_32 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_33 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_34 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_35 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_36 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_37 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_38 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_39 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_40 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_41 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_43 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_44 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_45 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_46 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_47 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_48 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_49 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_51 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_52 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_53 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_54 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_55 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_56 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_57 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_58 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_59 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_63 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_64 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_65 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_67 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_68 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
    let _ = black_box(fp_expecting_len_71 as fn(&u8, &mut Formatter<'_>) -> fmt::Result);
}

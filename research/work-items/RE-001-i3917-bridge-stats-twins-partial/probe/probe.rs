use std::collections::{BTreeMap, BTreeSet};
use indexmap::IndexMap;

pub type Addr = primitive_types::H160;
#[derive(Clone, Copy, Default)]
pub struct Ts { pub a: u32, pub b: u32, pub c: u32 }

pub enum Kind { A, B, C, D, E, F }
pub struct Big { pub w: [u64; 7], pub kind: Kind }

pub mod bridge2 {
use super::*;
}
#[derive(Default)]
pub struct Stats { pub signed: u64, pub total: u64, pub missed_since: Ts }

#[repr(C)]
pub struct Val { pub a: u64, pub b: u64, pub jail: u64, pub rest: [u64; 5] }

pub struct Src { _p: [u64; 9] }
pub struct Votes { _p: [u64; 9] }
pub struct Cfg { _p: [u64; 3] }

#[repr(C)]
pub struct State {
    pub _pad0: [u64; 3],
    pub votes: Votes,
    pub src: Src,
    pub _pad1: [u64; 27],
    pub stats: BTreeMap<Addr, Stats>,
    pub _pad2: [u64; 5],
    pub cfg: Cfg,
    pub last: Ts,
}

#[repr(C)]
pub struct Ctx { pub _pad: [u8; 0x14d8], pub vals: IndexMap<Addr, Val> }

pub struct Arg { pub set: *const BTreeSet<Addr> }

extern "Rust" {
    fn prune(stats: &mut BTreeMap<Addr, Stats>, set: &BTreeSet<Addr>);
    fn next_item(src: &mut Src, cfg: &Cfg, a: &u64) -> Option<(Ts, Big)>;
    #[track_caller]
    fn apply(v: &mut Votes, b: Big, arg: &Arg) -> Option<BTreeSet<Addr>>;
}


#[no_mangle]
pub fn fill_0(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(1) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_1(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(2) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_2(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(3) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_3(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(4) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_4(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(5) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_5(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(6) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_6(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(7) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_7(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(8) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_8(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(9) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_9(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(10) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_10(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(11) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_11(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(12) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_12(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(13) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_13(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(14) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_14(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(15) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_15(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(16) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_16(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(17) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_17(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(18) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_18(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(19) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_19(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(20) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_20(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(21) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_21(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(22) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_22(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(23) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_23(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(24) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_24(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(25) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_25(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(26) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_26(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(27) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_27(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(28) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_28(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(29) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_29(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(30) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_30(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(31) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_31(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(32) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_32(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(33) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_33(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(34) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_34(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(35) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_35(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(36) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_36(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(37) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_37(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(38) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_38(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(39) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_39(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(40) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_40(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(41) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_41(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(42) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_42(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(43) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_43(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(44) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_44(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(45) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_45(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(46) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_46(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(47) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_47(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(48) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_48(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(49) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_49(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(50) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_50(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(51) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_51(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(52) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_52(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(53) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_53(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(54) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_54(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(55) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_55(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(56) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_56(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(57) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_57(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(58) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_58(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(59) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_59(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(60) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_60(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(1) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_61(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(2) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_62(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(3) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_63(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(4) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_64(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(5) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_65(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(6) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_66(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(7) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_67(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(8) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_68(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(9) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_69(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(10) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_70(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(11) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_71(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(12) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_72(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(13) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_73(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(14) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_74(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(15) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_75(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(16) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_76(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(17) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_77(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(18) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_78(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(19) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn fill_79(x: &mut [u64; 64], y: u64) -> u64 { let mut a = y; for i in 0..64 { a = a.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(20) ^ x[i]; x[i] = a; } a }

#[no_mangle]
pub fn twin(st: &mut State, a: &u64, arg: &Arg, ctx: &mut Ctx) {
    let all = unsafe { &*arg.set };
    unsafe { prune(&mut st.stats, all) };
    while let Some((ts, big)) = unsafe { next_item(&mut st.src, &st.cfg, a) } {
        let r = unsafe { apply(&mut st.votes, big, arg) };
        st.last = ts;
        if let Some(signers) = r {
            for &s in signers.iter() {
                if let Some(v) = ctx.vals.get_mut(&s) {
                    v.jail = v.jail.saturating_sub(2);
                }
            }
            for &addr in all.iter() {
                let e = or_def(ent(&mut st.stats, addr));
                e.total = e.total.saturating_add(1);
                if signers.contains(&addr) {
                    e.signed = e.signed.saturating_add(1);
                    e.missed_since.a = 0;
                } else if e.missed_since.a == 0 {
                    e.missed_since = ts;
                }
            }
            drop(signers.into_iter());
        }
    }
}

#[no_mangle]
pub fn v_a(m: &mut BTreeMap<Addr, Stats>, k: &Addr) -> u64 { let e = m.entry(*k).or_default(); e.total += 3; e.signed }
#[no_mangle]
pub fn v_b(m: &mut BTreeMap<Addr, Stats>, k: &Addr) -> u64 { let e = m.entry(*k).or_default(); e.signed += 5; e.total }
#[no_mangle]
pub fn v_c(m: &mut BTreeMap<Addr, Stats>, k: &Addr) -> u32 { let e = m.entry(*k).or_default(); e.missed_since.b += 1; e.missed_since.a }
use std::collections::btree_map::Entry;
#[inline(never)]
pub fn ent(m: &mut BTreeMap<Addr, Stats>, k: Addr) -> Entry<Addr, Stats> { m.entry(k) }
#[inline(never)]
pub fn or_def(e: Entry<Addr, Stats>) -> &mut Stats { e.or_default() }

#[no_mangle]
pub fn v_g(m: &IndexMap<Addr, u64>, k: &Addr) -> u64 { m.get(k).copied().unwrap_or(9) }
#[no_mangle]
pub fn v_h(m: &IndexMap<Addr, u32>, k: &Addr) -> u32 { m.get(k).copied().unwrap_or(9) }
#[no_mangle]
pub fn v_i(m: &mut IndexMap<Addr, Val>, k: &Addr) -> u64 { m.swap_remove(k).map(|v| v.a).unwrap_or(9) }
#[no_mangle]
pub fn v_j(m: &mut IndexMap<Addr, Val>, k: &Addr) -> u64 { m.shift_remove(k).map(|v| v.a).unwrap_or(9) }

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod other {
use super::*;
#[no_mangle]
pub fn im_0(m: &mut IndexMap<u64, Val>, k: &u64) -> u64 { m.get_mut(k).map(|v| v.a).unwrap_or(9) + m.swap_remove(k).map(|v| v.b).unwrap_or(1) }
#[no_mangle]
pub fn bt_0(m: &mut BTreeMap<u64, Stats>, k: u64) -> u64 { m.entry(k).or_default().total }
#[no_mangle]
pub fn im_1(m: &mut IndexMap<u32, Val>, k: &u32) -> u64 { m.get_mut(k).map(|v| v.a).unwrap_or(9) + m.swap_remove(k).map(|v| v.b).unwrap_or(1) }
#[no_mangle]
pub fn bt_1(m: &mut BTreeMap<u32, Stats>, k: u32) -> u64 { m.entry(k).or_default().total }
#[no_mangle]
pub fn im_2(m: &mut IndexMap<u16, Val>, k: &u16) -> u64 { m.get_mut(k).map(|v| v.a).unwrap_or(9) + m.swap_remove(k).map(|v| v.b).unwrap_or(1) }
#[no_mangle]
pub fn bt_2(m: &mut BTreeMap<u16, Stats>, k: u16) -> u64 { m.entry(k).or_default().total }
#[no_mangle]
pub fn im_3(m: &mut IndexMap<i64, Val>, k: &i64) -> u64 { m.get_mut(k).map(|v| v.a).unwrap_or(9) + m.swap_remove(k).map(|v| v.b).unwrap_or(1) }
#[no_mangle]
pub fn bt_3(m: &mut BTreeMap<i64, Stats>, k: i64) -> u64 { m.entry(k).or_default().total }
#[no_mangle]
pub fn im_4(m: &mut IndexMap<i32, Val>, k: &i32) -> u64 { m.get_mut(k).map(|v| v.a).unwrap_or(9) + m.swap_remove(k).map(|v| v.b).unwrap_or(1) }
#[no_mangle]
pub fn bt_4(m: &mut BTreeMap<i32, Stats>, k: i32) -> u64 { m.entry(k).or_default().total }
#[no_mangle]
pub fn im_5(m: &mut IndexMap<(u64,u64), Val>, k: &(u64,u64)) -> u64 { m.get_mut(k).map(|v| v.a).unwrap_or(9) + m.swap_remove(k).map(|v| v.b).unwrap_or(1) }
#[no_mangle]
pub fn bt_5(m: &mut BTreeMap<(u64,u64), Stats>, k: (u64,u64)) -> u64 { m.entry(k).or_default().total }
#[no_mangle]
pub fn im_6(m: &mut IndexMap<[u8; 32], Val>, k: &[u8; 32]) -> u64 { m.get_mut(k).map(|v| v.a).unwrap_or(9) + m.swap_remove(k).map(|v| v.b).unwrap_or(1) }
#[no_mangle]
pub fn bt_6(m: &mut BTreeMap<[u8; 32], Stats>, k: [u8; 32]) -> u64 { m.entry(k).or_default().total }
#[no_mangle]
pub fn im_7(m: &mut IndexMap<u128, Val>, k: &u128) -> u64 { m.get_mut(k).map(|v| v.a).unwrap_or(9) + m.swap_remove(k).map(|v| v.b).unwrap_or(1) }
#[no_mangle]
pub fn bt_7(m: &mut BTreeMap<u128, Stats>, k: u128) -> u64 { m.entry(k).or_default().total }
}

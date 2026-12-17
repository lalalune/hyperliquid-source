// Same source as ../probe/probe.rs. The fill_N functions only enlarge the root-module codegen unit,
// so that the alloc btree-map and vec-collect instances merge with each other and not with it.
include!("../probe/probe.rs");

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

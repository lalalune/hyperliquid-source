//! Layout stand-in instantiations: one `PairStore<K, V>` per element
//! (stride, key offset, value offset) observed in #115 `collect_seq` bodies.
//! K/V are harness-local layout stand-ins, not recovered Hyperliquid types.
#![allow(dead_code)]
use crate::pairstore::{PairStore, UnknownLen};
use std::collections::BTreeMap;
use std::hint::black_box;

use serde::Serialize;

#[derive(Serialize, Default, Clone)]
pub struct S1 { pub f0: u64 }
#[derive(Serialize, Default, Clone)]
pub struct S2 { pub f0: u64, pub f1: u64 }
#[derive(Serialize, Default, Clone)]
pub struct S3 { pub f0: u64, pub f1: u64, pub f2: u64 }
#[derive(Serialize, Default, Clone)]
pub struct S4 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64 }
#[derive(Serialize, Default, Clone)]
pub struct S5 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64 }
#[derive(Serialize, Default, Clone)]
pub struct S6 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64 }
#[derive(Serialize, Default, Clone)]
pub struct S7 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64 }
#[derive(Serialize, Default, Clone)]
pub struct S8 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64 }
#[derive(Serialize, Default, Clone)]
pub struct S9 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64 }
#[derive(Serialize, Default, Clone)]
pub struct S10 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64 }
#[derive(Serialize, Default, Clone)]
pub struct S11 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64, pub f10: u64 }
#[derive(Serialize, Default, Clone)]
pub struct S13 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64, pub f10: u64, pub f11: u64, pub f12: u64 }
#[derive(Serialize, Default, Clone)]
pub struct S14 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64, pub f10: u64, pub f11: u64, pub f12: u64, pub f13: u64 }
#[derive(Serialize, Default, Clone)]
pub struct S16 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64, pub f10: u64, pub f11: u64, pub f12: u64, pub f13: u64, pub f14: u64, pub f15: u64 }
#[derive(Serialize, Default, Clone)]
pub struct S20 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64, pub f10: u64, pub f11: u64, pub f12: u64, pub f13: u64, pub f14: u64, pub f15: u64, pub f16: u64, pub f17: u64, pub f18: u64, pub f19: u64 }
#[derive(Serialize, Default, Clone)]
pub struct S22 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64, pub f10: u64, pub f11: u64, pub f12: u64, pub f13: u64, pub f14: u64, pub f15: u64, pub f16: u64, pub f17: u64, pub f18: u64, pub f19: u64, pub f20: u64, pub f21: u64 }
#[derive(Serialize, Default, Clone)]
pub struct S23 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64, pub f10: u64, pub f11: u64, pub f12: u64, pub f13: u64, pub f14: u64, pub f15: u64, pub f16: u64, pub f17: u64, pub f18: u64, pub f19: u64, pub f20: u64, pub f21: u64, pub f22: u64 }
#[derive(Serialize, Default, Clone)]
pub struct S25 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64, pub f10: u64, pub f11: u64, pub f12: u64, pub f13: u64, pub f14: u64, pub f15: u64, pub f16: u64, pub f17: u64, pub f18: u64, pub f19: u64, pub f20: u64, pub f21: u64, pub f22: u64, pub f23: u64, pub f24: u64 }
#[derive(Serialize, Default, Clone)]
pub struct S27 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64, pub f10: u64, pub f11: u64, pub f12: u64, pub f13: u64, pub f14: u64, pub f15: u64, pub f16: u64, pub f17: u64, pub f18: u64, pub f19: u64, pub f20: u64, pub f21: u64, pub f22: u64, pub f23: u64, pub f24: u64, pub f25: u64, pub f26: u64 }
#[derive(Serialize, Default, Clone)]
pub struct G3 { pub s0: String }
#[derive(Serialize, Default, Clone)]
pub struct G4 { pub s0: String, pub u0: u64 }
#[derive(Serialize, Default, Clone)]
pub struct G5 { pub s0: String, pub u0: u64, pub u1: u64 }
#[derive(Serialize, Default, Clone)]
pub struct G6 { pub s0: String, pub s1: String }
#[derive(Serialize, Default, Clone)]
pub struct G7 { pub s0: String, pub s1: String, pub u0: u64 }
#[derive(Serialize, Default, Clone)]
pub struct G8 { pub s0: String, pub s1: String, pub u0: u64, pub u1: u64 }
#[derive(Serialize, Default, Clone)]
pub struct G9 { pub s0: String, pub s1: String, pub s2: String }
#[derive(Serialize, Default, Clone)]
pub struct G10 { pub s0: String, pub s1: String, pub s2: String, pub u0: u64 }
#[derive(Serialize, Default, Clone)]
pub struct G11 { pub s0: String, pub s1: String, pub s2: String, pub u0: u64, pub u1: u64 }
#[derive(Serialize, Default, Clone)]
pub struct G13 { pub s0: String, pub s1: String, pub s2: String, pub s3: String, pub u0: u64 }
#[derive(Serialize, Default, Clone)]
pub struct G14 { pub s0: String, pub s1: String, pub s2: String, pub s3: String, pub u0: u64, pub u1: u64 }
#[derive(Serialize, Default, Clone)]
pub struct G16 { pub s0: String, pub s1: String, pub s2: String, pub s3: String, pub s4: String, pub u0: u64 }
#[derive(Serialize, Default, Clone)]
pub struct G20 { pub s0: String, pub s1: String, pub s2: String, pub s3: String, pub s4: String, pub s5: String, pub u0: u64, pub u1: u64 }
#[derive(Serialize, Default, Clone)]
pub struct G22 { pub s0: String, pub s1: String, pub s2: String, pub s3: String, pub s4: String, pub s5: String, pub s6: String, pub u0: u64 }
#[derive(Serialize, Default, Clone)]
pub struct G23 { pub s0: String, pub s1: String, pub s2: String, pub s3: String, pub s4: String, pub s5: String, pub s6: String, pub u0: u64, pub u1: u64 }
#[derive(Serialize, Default, Clone)]
pub struct G25 { pub s0: String, pub s1: String, pub s2: String, pub s3: String, pub s4: String, pub s5: String, pub s6: String, pub s7: String, pub u0: u64 }
#[derive(Serialize, Default, Clone)]
pub struct G27 { pub s0: String, pub s1: String, pub s2: String, pub s3: String, pub s4: String, pub s5: String, pub s6: String, pub s7: String, pub s8: String }
#[derive(Serialize, Default, Clone)]
pub struct Q2 { pub a: u64, pub b0: u32, pub b1: u32 }
#[derive(Serialize, Default, Clone)]
pub struct Q3 { pub a: u64, pub b0: u32, pub b1: u32, pub b2: u32, pub b3: u32 }
#[derive(Serialize, Default, Clone)]
pub struct Q4 { pub a: u64, pub b0: u32, pub b1: u32, pub b2: u32, pub b3: u32, pub b4: u32, pub b5: u32 }
#[derive(Serialize, Default, Clone)]
pub struct Q5 { pub a: u64, pub b0: u32, pub b1: u32, pub b2: u32, pub b3: u32, pub b4: u32, pub b5: u32, pub b6: u32, pub b7: u32 }
#[derive(Serialize, Default, Clone)]
pub struct Q6 { pub a: u64, pub b0: u32, pub b1: u32, pub b2: u32, pub b3: u32, pub b4: u32, pub b5: u32, pub b6: u32, pub b7: u32, pub b8: u32, pub b9: u32 }
#[derive(Serialize, Default, Clone)]
pub struct Q7 { pub a: u64, pub b0: u32, pub b1: u32, pub b2: u32, pub b3: u32, pub b4: u32, pub b5: u32, pub b6: u32, pub b7: u32, pub b8: u32, pub b9: u32, pub b10: u32, pub b11: u32 }
#[derive(Serialize, Default, Clone)]
pub struct Q8 { pub a: u64, pub b0: u32, pub b1: u32, pub b2: u32, pub b3: u32, pub b4: u32, pub b5: u32, pub b6: u32, pub b7: u32, pub b8: u32, pub b9: u32, pub b10: u32, pub b11: u32, pub b12: u32, pub b13: u32 }
#[derive(Serialize, Default, Clone)]
pub struct Q9 { pub a: u64, pub b0: u32, pub b1: u32, pub b2: u32, pub b3: u32, pub b4: u32, pub b5: u32, pub b6: u32, pub b7: u32, pub b8: u32, pub b9: u32, pub b10: u32, pub b11: u32, pub b12: u32, pub b13: u32, pub b14: u32, pub b15: u32 }
#[derive(Serialize, Default, Clone)]
pub struct Q10 { pub a: u64, pub b0: u32, pub b1: u32, pub b2: u32, pub b3: u32, pub b4: u32, pub b5: u32, pub b6: u32, pub b7: u32, pub b8: u32, pub b9: u32, pub b10: u32, pub b11: u32, pub b12: u32, pub b13: u32, pub b14: u32, pub b15: u32, pub b16: u32, pub b17: u32 }
#[derive(Serialize, Default, Clone)]
pub struct Q11 { pub a: u64, pub b0: u32, pub b1: u32, pub b2: u32, pub b3: u32, pub b4: u32, pub b5: u32, pub b6: u32, pub b7: u32, pub b8: u32, pub b9: u32, pub b10: u32, pub b11: u32, pub b12: u32, pub b13: u32, pub b14: u32, pub b15: u32, pub b16: u32, pub b17: u32, pub b18: u32, pub b19: u32 }
#[derive(Serialize, Default, Clone)]
pub struct Q13 { pub a: u64, pub b0: u32, pub b1: u32, pub b2: u32, pub b3: u32, pub b4: u32, pub b5: u32, pub b6: u32, pub b7: u32, pub b8: u32, pub b9: u32, pub b10: u32, pub b11: u32, pub b12: u32, pub b13: u32, pub b14: u32, pub b15: u32, pub b16: u32, pub b17: u32, pub b18: u32, pub b19: u32, pub b20: u32, pub b21: u32, pub b22: u32, pub b23: u32 }
#[derive(Serialize, Default, Clone)]
pub struct Q14 { pub a: u64, pub b0: u32, pub b1: u32, pub b2: u32, pub b3: u32, pub b4: u32, pub b5: u32, pub b6: u32, pub b7: u32, pub b8: u32, pub b9: u32, pub b10: u32, pub b11: u32, pub b12: u32, pub b13: u32, pub b14: u32, pub b15: u32, pub b16: u32, pub b17: u32, pub b18: u32, pub b19: u32, pub b20: u32, pub b21: u32, pub b22: u32, pub b23: u32, pub b24: u32, pub b25: u32 }
#[derive(Serialize, Default, Clone)]
pub struct Q16 { pub a: u64, pub b0: u32, pub b1: u32, pub b2: u32, pub b3: u32, pub b4: u32, pub b5: u32, pub b6: u32, pub b7: u32, pub b8: u32, pub b9: u32, pub b10: u32, pub b11: u32, pub b12: u32, pub b13: u32, pub b14: u32, pub b15: u32, pub b16: u32, pub b17: u32, pub b18: u32, pub b19: u32, pub b20: u32, pub b21: u32, pub b22: u32, pub b23: u32, pub b24: u32, pub b25: u32, pub b26: u32, pub b27: u32, pub b28: u32, pub b29: u32 }

macro_rules! combo {
    ($m:ident, $K:ty, $V:ty) => {
        pub mod $m {
            use super::*;
            #[inline(never)]
            pub fn run() {
                let mut t = BTreeMap::new();
                t.insert(<$K>::default(), <$V>::default());
                let st: PairStore<$K, $V> = PairStore::Tree(t);
                let _ = black_box(rmp_serde::to_vec(black_box(&st)));
                let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&st)))));
                let v = <$V>::default();
                let _ = black_box(rmp_serde::to_vec(black_box(&v)));
                let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
            }
        }
    };
}

combo!(c_b20_h3, [u8; 20], [u32; 3]);
combo!(c_b20_ou64, [u8; 20], Option<u64>);
combo!(c_b20_string, [u8; 20], String);
combo!(c_b20_u128, [u8; 20], u128);
combo!(c_b20_u16, [u8; 20], u16);
combo!(c_b20_u64, [u8; 20], u64);
combo!(c_b20_u8, [u8; 20], u8);
combo!(c_b20_unit, [u8; 20], ());
combo!(c_b20_w10, [u8; 20], [u64; 10]);
combo!(c_b20_w11, [u8; 20], [u64; 11]);
combo!(c_b20_w16, [u8; 20], [u64; 16]);
combo!(c_b20_w23, [u8; 20], [u64; 23]);
combo!(c_b20_w4, [u8; 20], [u64; 4]);
combo!(c_b20_w5, [u8; 20], [u64; 5]);
combo!(c_b20_w6, [u8; 20], [u64; 6]);
combo!(c_b20_w7, [u8; 20], [u64; 7]);
combo!(c_b20_w9, [u8; 20], [u64; 9]);
combo!(c_b32_g16, [u8; 32], G16);
combo!(c_b32_g8, [u8; 32], G8);
combo!(c_b32_g9, [u8; 32], G9);
combo!(c_b32_q16, [u8; 32], Q16);
combo!(c_b32_q2, [u8; 32], Q2);
combo!(c_b32_q8, [u8; 32], Q8);
combo!(c_b32_q9, [u8; 32], Q9);
combo!(c_b32_s16, [u8; 32], S16);
combo!(c_b32_s2, [u8; 32], S2);
combo!(c_b32_s8, [u8; 32], S8);
combo!(c_b32_s9, [u8; 32], S9);
combo!(c_b32_u128, [u8; 32], u128);
combo!(c_b32_u8, [u8; 32], u8);
combo!(c_b32_w16, [u8; 32], [u64; 16]);
combo!(c_b32_w8, [u8; 32], [u64; 8]);
combo!(c_b32_w9, [u8; 32], [u64; 9]);
combo!(c_ou64_b20, Option<u64>, [u8; 20]);
combo!(c_ou64_b32, Option<u64>, [u8; 32]);
combo!(c_ou64_u8, Option<u64>, u8);
combo!(c_ou64_w5, Option<u64>, [u64; 5]);
combo!(c_ou64_w7, Option<u64>, [u64; 7]);
combo!(c_string_b20, String, [u8; 20]);
combo!(c_string_b32, String, [u8; 32]);
combo!(c_string_g10, String, G10);
combo!(c_string_g11, String, G11);
combo!(c_string_g16, String, G16);
combo!(c_string_g23, String, G23);
combo!(c_string_g3, String, G3);
combo!(c_string_g4, String, G4);
combo!(c_string_g5, String, G5);
combo!(c_string_g6, String, G6);
combo!(c_string_g7, String, G7);
combo!(c_string_g9, String, G9);
combo!(c_string_ou64, String, Option<u64>);
combo!(c_string_q10, String, Q10);
combo!(c_string_q11, String, Q11);
combo!(c_string_q16, String, Q16);
combo!(c_string_q2, String, Q2);
combo!(c_string_q3, String, Q3);
combo!(c_string_q4, String, Q4);
combo!(c_string_q5, String, Q5);
combo!(c_string_q6, String, Q6);
combo!(c_string_q7, String, Q7);
combo!(c_string_q9, String, Q9);
combo!(c_string_s1, String, S1);
combo!(c_string_s10, String, S10);
combo!(c_string_s11, String, S11);
combo!(c_string_s16, String, S16);
combo!(c_string_s2, String, S2);
combo!(c_string_s23, String, S23);
combo!(c_string_s3, String, S3);
combo!(c_string_s4, String, S4);
combo!(c_string_s5, String, S5);
combo!(c_string_s6, String, S6);
combo!(c_string_s7, String, S7);
combo!(c_string_s9, String, S9);
combo!(c_string_string, String, String);
combo!(c_string_u128, String, u128);
combo!(c_string_u8, String, u8);
combo!(c_string_w10, String, [u64; 10]);
combo!(c_string_w11, String, [u64; 11]);
combo!(c_string_w16, String, [u64; 16]);
combo!(c_string_w23, String, [u64; 23]);
combo!(c_string_w5, String, [u64; 5]);
combo!(c_string_w6, String, [u64; 6]);
combo!(c_string_w7, String, [u64; 7]);
combo!(c_string_w9, String, [u64; 9]);
combo!(c_u128_b20, u128, [u8; 20]);
combo!(c_u128_g3, u128, G3);
combo!(c_u128_g4, u128, G4);
combo!(c_u128_g5, u128, G5);
combo!(c_u128_g7, u128, G7);
combo!(c_u128_q3, u128, Q3);
combo!(c_u128_q4, u128, Q4);
combo!(c_u128_q5, u128, Q5);
combo!(c_u128_q7, u128, Q7);
combo!(c_u128_s1, u128, S1);
combo!(c_u128_s3, u128, S3);
combo!(c_u128_s4, u128, S4);
combo!(c_u128_s5, u128, S5);
combo!(c_u128_s7, u128, S7);
combo!(c_u16_u8, u16, u8);
combo!(c_u32_ou64, u32, Option<u64>);
combo!(c_u32_string, u32, String);
combo!(c_u32_u64, u32, u64);
combo!(c_u32_unit, u32, ());
combo!(c_u32_w11, u32, [u64; 11]);
combo!(c_u32_w13, u32, [u64; 13]);
combo!(c_u32_w14, u32, [u64; 14]);
combo!(c_u32_w16, u32, [u64; 16]);
combo!(c_u32_w20, u32, [u64; 20]);
combo!(c_u32_w22, u32, [u64; 22]);
combo!(c_u32_w25, u32, [u64; 25]);
combo!(c_u32_w27, u32, [u64; 27]);
combo!(c_u32_w4, u32, [u64; 4]);
combo!(c_u32_w5, u32, [u64; 5]);
combo!(c_u32_w6, u32, [u64; 6]);
combo!(c_u32_w8, u32, [u64; 8]);
combo!(c_u32_w9, u32, [u64; 9]);
combo!(c_u64_b20, u64, [u8; 20]);
combo!(c_u64_b32, u64, [u8; 32]);
combo!(c_u64_g11, u64, G11);
combo!(c_u64_g13, u64, G13);
combo!(c_u64_g14, u64, G14);
combo!(c_u64_g20, u64, G20);
combo!(c_u64_g22, u64, G22);
combo!(c_u64_g25, u64, G25);
combo!(c_u64_g27, u64, G27);
combo!(c_u64_g3, u64, G3);
combo!(c_u64_g4, u64, G4);
combo!(c_u64_g5, u64, G5);
combo!(c_u64_g6, u64, G6);
combo!(c_u64_g8, u64, G8);
combo!(c_u64_g9, u64, G9);
combo!(c_u64_ou64, u64, Option<u64>);
combo!(c_u64_q11, u64, Q11);
combo!(c_u64_q13, u64, Q13);
combo!(c_u64_q14, u64, Q14);
combo!(c_u64_q2, u64, Q2);
combo!(c_u64_q3, u64, Q3);
combo!(c_u64_q4, u64, Q4);
combo!(c_u64_q5, u64, Q5);
combo!(c_u64_q6, u64, Q6);
combo!(c_u64_q8, u64, Q8);
combo!(c_u64_q9, u64, Q9);
combo!(c_u64_s1, u64, S1);
combo!(c_u64_s11, u64, S11);
combo!(c_u64_s13, u64, S13);
combo!(c_u64_s14, u64, S14);
combo!(c_u64_s2, u64, S2);
combo!(c_u64_s20, u64, S20);
combo!(c_u64_s22, u64, S22);
combo!(c_u64_s25, u64, S25);
combo!(c_u64_s27, u64, S27);
combo!(c_u64_s3, u64, S3);
combo!(c_u64_s4, u64, S4);
combo!(c_u64_s5, u64, S5);
combo!(c_u64_s6, u64, S6);
combo!(c_u64_s8, u64, S8);
combo!(c_u64_s9, u64, S9);
combo!(c_u64_u128, u64, u128);
combo!(c_u64_u64, u64, u64);
combo!(c_u64_u8, u64, u8);
combo!(c_u64_w11, u64, [u64; 11]);
combo!(c_u64_w13, u64, [u64; 13]);
combo!(c_u64_w14, u64, [u64; 14]);
combo!(c_u64_w16, u64, [u64; 16]);
combo!(c_u64_w20, u64, [u64; 20]);
combo!(c_u64_w22, u64, [u64; 22]);
combo!(c_u64_w25, u64, [u64; 25]);
combo!(c_u64_w27, u64, [u64; 27]);
combo!(c_u64_w5, u64, [u64; 5]);
combo!(c_u64_w6, u64, [u64; 6]);
combo!(c_u64_w8, u64, [u64; 8]);
combo!(c_u64_w9, u64, [u64; 9]);
combo!(c_u8_ou64, u8, Option<u64>);
combo!(c_u8_string, u8, String);
combo!(c_u8_u128, u8, u128);
combo!(c_u8_u16, u8, u16);
combo!(c_u8_u64, u8, u64);
combo!(c_u8_w11, u8, [u64; 11]);
combo!(c_u8_w13, u8, [u64; 13]);
combo!(c_u8_w14, u8, [u64; 14]);
combo!(c_u8_w16, u8, [u64; 16]);
combo!(c_u8_w20, u8, [u64; 20]);
combo!(c_u8_w22, u8, [u64; 22]);
combo!(c_u8_w25, u8, [u64; 25]);
combo!(c_u8_w27, u8, [u64; 27]);
combo!(c_u8_w4, u8, [u64; 4]);
combo!(c_u8_w5, u8, [u64; 5]);
combo!(c_u8_w6, u8, [u64; 6]);
combo!(c_u8_w8, u8, [u64; 8]);
combo!(c_u8_w9, u8, [u64; 9]);
combo!(c_unit_b20, (), [u8; 20]);
combo!(c_unit_w5, (), [u64; 5]);
combo!(c_unit_w8, (), [u64; 8]);
combo!(c_vu8_b20, Vec<u8>, [u8; 20]);
combo!(c_vu8_b32, Vec<u8>, [u8; 32]);
combo!(c_vu8_ou64, Vec<u8>, Option<u64>);
combo!(c_vu8_u8, Vec<u8>, u8);
combo!(c_vu8_w10, Vec<u8>, [u64; 10]);
combo!(c_vu8_w11, Vec<u8>, [u64; 11]);
combo!(c_vu8_w16, Vec<u8>, [u64; 16]);
combo!(c_vu8_w23, Vec<u8>, [u64; 23]);
combo!(c_vu8_w5, Vec<u8>, [u64; 5]);
combo!(c_vu8_w6, Vec<u8>, [u64; 6]);
combo!(c_vu8_w7, Vec<u8>, [u64; 7]);
combo!(c_vu8_w9, Vec<u8>, [u64; 9]);
combo!(c_w2_b20, [u64; 2], [u8; 20]);
combo!(c_w2_b32, [u64; 2], [u8; 32]);
combo!(c_w2_g3, [u64; 2], G3);
combo!(c_w2_g4, [u64; 2], G4);
combo!(c_w2_g5, [u64; 2], G5);
combo!(c_w2_g7, [u64; 2], G7);
combo!(c_w2_q3, [u64; 2], Q3);
combo!(c_w2_q4, [u64; 2], Q4);
combo!(c_w2_q5, [u64; 2], Q5);
combo!(c_w2_q7, [u64; 2], Q7);
combo!(c_w2_s1, [u64; 2], S1);
combo!(c_w2_s3, [u64; 2], S3);
combo!(c_w2_s4, [u64; 2], S4);
combo!(c_w2_s5, [u64; 2], S5);
combo!(c_w2_s7, [u64; 2], S7);
combo!(c_w2_u8, [u64; 2], u8);
combo!(c_w2_w5, [u64; 2], [u64; 5]);
combo!(c_w2_w7, [u64; 2], [u64; 7]);
combo!(c_w22_w16, [u64; 22], [u64; 16]);
combo!(c_w3_g10, [u64; 3], G10);
combo!(c_w3_g11, [u64; 3], G11);
combo!(c_w3_g16, [u64; 3], G16);
combo!(c_w3_g23, [u64; 3], G23);
combo!(c_w3_g3, [u64; 3], G3);
combo!(c_w3_g4, [u64; 3], G4);
combo!(c_w3_g5, [u64; 3], G5);
combo!(c_w3_g6, [u64; 3], G6);
combo!(c_w3_g7, [u64; 3], G7);
combo!(c_w3_g9, [u64; 3], G9);
combo!(c_w3_q10, [u64; 3], Q10);
combo!(c_w3_q11, [u64; 3], Q11);
combo!(c_w3_q16, [u64; 3], Q16);
combo!(c_w3_q2, [u64; 3], Q2);
combo!(c_w3_q3, [u64; 3], Q3);
combo!(c_w3_q4, [u64; 3], Q4);
combo!(c_w3_q5, [u64; 3], Q5);
combo!(c_w3_q6, [u64; 3], Q6);
combo!(c_w3_q7, [u64; 3], Q7);
combo!(c_w3_q9, [u64; 3], Q9);
combo!(c_w3_s1, [u64; 3], S1);
combo!(c_w3_s10, [u64; 3], S10);
combo!(c_w3_s11, [u64; 3], S11);
combo!(c_w3_s16, [u64; 3], S16);
combo!(c_w3_s2, [u64; 3], S2);
combo!(c_w3_s23, [u64; 3], S23);
combo!(c_w3_s3, [u64; 3], S3);
combo!(c_w3_s4, [u64; 3], S4);
combo!(c_w3_s5, [u64; 3], S5);
combo!(c_w3_s6, [u64; 3], S6);
combo!(c_w3_s7, [u64; 3], S7);
combo!(c_w3_s9, [u64; 3], S9);
combo!(c_w30_w8, [u64; 30], [u64; 8]);
combo!(c_w4_g16, [u64; 4], G16);
combo!(c_w4_g8, [u64; 4], G8);
combo!(c_w4_g9, [u64; 4], G9);
combo!(c_w4_q16, [u64; 4], Q16);
combo!(c_w4_q2, [u64; 4], Q2);
combo!(c_w4_q8, [u64; 4], Q8);
combo!(c_w4_q9, [u64; 4], Q9);
combo!(c_w4_s16, [u64; 4], S16);
combo!(c_w4_s2, [u64; 4], S2);
combo!(c_w4_s8, [u64; 4], S8);
combo!(c_w4_s9, [u64; 4], S9);
combo!(c_w4_w16, [u64; 4], [u64; 16]);
combo!(c_w4_w8, [u64; 4], [u64; 8]);
combo!(c_w4_w9, [u64; 4], [u64; 9]);
combo!(c_w5_unit, [u64; 5], ());
combo!(c_w8_g5, [u64; 8], G5);
combo!(c_w8_g9, [u64; 8], G9);
combo!(c_w8_q5, [u64; 8], Q5);
combo!(c_w8_q9, [u64; 8], Q9);
combo!(c_w8_s5, [u64; 8], S5);
combo!(c_w8_s9, [u64; 8], S9);
combo!(c_w8_unit, [u64; 8], ());
combo!(c_w8_w5, [u64; 8], [u64; 5]);
combo!(c_w8_w9, [u64; 8], [u64; 9]);

#[inline(never)]
pub fn run_all() {
    c_b20_h3::run();
    c_b20_ou64::run();
    c_b20_string::run();
    c_b20_u128::run();
    c_b20_u16::run();
    c_b20_u64::run();
    c_b20_u8::run();
    c_b20_unit::run();
    c_b20_w10::run();
    c_b20_w11::run();
    c_b20_w16::run();
    c_b20_w23::run();
    c_b20_w4::run();
    c_b20_w5::run();
    c_b20_w6::run();
    c_b20_w7::run();
    c_b20_w9::run();
    c_b32_g16::run();
    c_b32_g8::run();
    c_b32_g9::run();
    c_b32_q16::run();
    c_b32_q2::run();
    c_b32_q8::run();
    c_b32_q9::run();
    c_b32_s16::run();
    c_b32_s2::run();
    c_b32_s8::run();
    c_b32_s9::run();
    c_b32_u128::run();
    c_b32_u8::run();
    c_b32_w16::run();
    c_b32_w8::run();
    c_b32_w9::run();
    c_ou64_b20::run();
    c_ou64_b32::run();
    c_ou64_u8::run();
    c_ou64_w5::run();
    c_ou64_w7::run();
    c_string_b20::run();
    c_string_b32::run();
    c_string_g10::run();
    c_string_g11::run();
    c_string_g16::run();
    c_string_g23::run();
    c_string_g3::run();
    c_string_g4::run();
    c_string_g5::run();
    c_string_g6::run();
    c_string_g7::run();
    c_string_g9::run();
    c_string_ou64::run();
    c_string_q10::run();
    c_string_q11::run();
    c_string_q16::run();
    c_string_q2::run();
    c_string_q3::run();
    c_string_q4::run();
    c_string_q5::run();
    c_string_q6::run();
    c_string_q7::run();
    c_string_q9::run();
    c_string_s1::run();
    c_string_s10::run();
    c_string_s11::run();
    c_string_s16::run();
    c_string_s2::run();
    c_string_s23::run();
    c_string_s3::run();
    c_string_s4::run();
    c_string_s5::run();
    c_string_s6::run();
    c_string_s7::run();
    c_string_s9::run();
    c_string_string::run();
    c_string_u128::run();
    c_string_u8::run();
    c_string_w10::run();
    c_string_w11::run();
    c_string_w16::run();
    c_string_w23::run();
    c_string_w5::run();
    c_string_w6::run();
    c_string_w7::run();
    c_string_w9::run();
    c_u128_b20::run();
    c_u128_g3::run();
    c_u128_g4::run();
    c_u128_g5::run();
    c_u128_g7::run();
    c_u128_q3::run();
    c_u128_q4::run();
    c_u128_q5::run();
    c_u128_q7::run();
    c_u128_s1::run();
    c_u128_s3::run();
    c_u128_s4::run();
    c_u128_s5::run();
    c_u128_s7::run();
    c_u16_u8::run();
    c_u32_ou64::run();
    c_u32_string::run();
    c_u32_u64::run();
    c_u32_unit::run();
    c_u32_w11::run();
    c_u32_w13::run();
    c_u32_w14::run();
    c_u32_w16::run();
    c_u32_w20::run();
    c_u32_w22::run();
    c_u32_w25::run();
    c_u32_w27::run();
    c_u32_w4::run();
    c_u32_w5::run();
    c_u32_w6::run();
    c_u32_w8::run();
    c_u32_w9::run();
    c_u64_b20::run();
    c_u64_b32::run();
    c_u64_g11::run();
    c_u64_g13::run();
    c_u64_g14::run();
    c_u64_g20::run();
    c_u64_g22::run();
    c_u64_g25::run();
    c_u64_g27::run();
    c_u64_g3::run();
    c_u64_g4::run();
    c_u64_g5::run();
    c_u64_g6::run();
    c_u64_g8::run();
    c_u64_g9::run();
    c_u64_ou64::run();
    c_u64_q11::run();
    c_u64_q13::run();
    c_u64_q14::run();
    c_u64_q2::run();
    c_u64_q3::run();
    c_u64_q4::run();
    c_u64_q5::run();
    c_u64_q6::run();
    c_u64_q8::run();
    c_u64_q9::run();
    c_u64_s1::run();
    c_u64_s11::run();
    c_u64_s13::run();
    c_u64_s14::run();
    c_u64_s2::run();
    c_u64_s20::run();
    c_u64_s22::run();
    c_u64_s25::run();
    c_u64_s27::run();
    c_u64_s3::run();
    c_u64_s4::run();
    c_u64_s5::run();
    c_u64_s6::run();
    c_u64_s8::run();
    c_u64_s9::run();
    c_u64_u128::run();
    c_u64_u64::run();
    c_u64_u8::run();
    c_u64_w11::run();
    c_u64_w13::run();
    c_u64_w14::run();
    c_u64_w16::run();
    c_u64_w20::run();
    c_u64_w22::run();
    c_u64_w25::run();
    c_u64_w27::run();
    c_u64_w5::run();
    c_u64_w6::run();
    c_u64_w8::run();
    c_u64_w9::run();
    c_u8_ou64::run();
    c_u8_string::run();
    c_u8_u128::run();
    c_u8_u16::run();
    c_u8_u64::run();
    c_u8_w11::run();
    c_u8_w13::run();
    c_u8_w14::run();
    c_u8_w16::run();
    c_u8_w20::run();
    c_u8_w22::run();
    c_u8_w25::run();
    c_u8_w27::run();
    c_u8_w4::run();
    c_u8_w5::run();
    c_u8_w6::run();
    c_u8_w8::run();
    c_u8_w9::run();
    c_unit_b20::run();
    c_unit_w5::run();
    c_unit_w8::run();
    c_vu8_b20::run();
    c_vu8_b32::run();
    c_vu8_ou64::run();
    c_vu8_u8::run();
    c_vu8_w10::run();
    c_vu8_w11::run();
    c_vu8_w16::run();
    c_vu8_w23::run();
    c_vu8_w5::run();
    c_vu8_w6::run();
    c_vu8_w7::run();
    c_vu8_w9::run();
    c_w2_b20::run();
    c_w2_b32::run();
    c_w2_g3::run();
    c_w2_g4::run();
    c_w2_g5::run();
    c_w2_g7::run();
    c_w2_q3::run();
    c_w2_q4::run();
    c_w2_q5::run();
    c_w2_q7::run();
    c_w2_s1::run();
    c_w2_s3::run();
    c_w2_s4::run();
    c_w2_s5::run();
    c_w2_s7::run();
    c_w2_u8::run();
    c_w2_w5::run();
    c_w2_w7::run();
    c_w22_w16::run();
    c_w3_g10::run();
    c_w3_g11::run();
    c_w3_g16::run();
    c_w3_g23::run();
    c_w3_g3::run();
    c_w3_g4::run();
    c_w3_g5::run();
    c_w3_g6::run();
    c_w3_g7::run();
    c_w3_g9::run();
    c_w3_q10::run();
    c_w3_q11::run();
    c_w3_q16::run();
    c_w3_q2::run();
    c_w3_q3::run();
    c_w3_q4::run();
    c_w3_q5::run();
    c_w3_q6::run();
    c_w3_q7::run();
    c_w3_q9::run();
    c_w3_s1::run();
    c_w3_s10::run();
    c_w3_s11::run();
    c_w3_s16::run();
    c_w3_s2::run();
    c_w3_s23::run();
    c_w3_s3::run();
    c_w3_s4::run();
    c_w3_s5::run();
    c_w3_s6::run();
    c_w3_s7::run();
    c_w3_s9::run();
    c_w30_w8::run();
    c_w4_g16::run();
    c_w4_g8::run();
    c_w4_g9::run();
    c_w4_q16::run();
    c_w4_q2::run();
    c_w4_q8::run();
    c_w4_q9::run();
    c_w4_s16::run();
    c_w4_s2::run();
    c_w4_s8::run();
    c_w4_s9::run();
    c_w4_w16::run();
    c_w4_w8::run();
    c_w4_w9::run();
    c_w5_unit::run();
    c_w8_g5::run();
    c_w8_g9::run();
    c_w8_q5::run();
    c_w8_q9::run();
    c_w8_s5::run();
    c_w8_s9::run();
    c_w8_unit::run();
    c_w8_w5::run();
    c_w8_w9::run();
}

//! Vec<T> / newtype(Vec<T>) element-stride stand-ins for #115 rmp-serde collect_seq bodies.
//! Element types are harness-local layout stand-ins with out-of-line Serialize bodies.
#![allow(dead_code)]
use crate::unk::UnknownLen;
use serde::Serialize;
use std::hint::black_box;

#[derive(Serialize, Default, Clone)]
pub struct E16v0 { pub u0: u64, pub u1: u64 }
#[derive(Serialize, Default, Clone)]
pub struct NE16v0(pub Vec<E16v0>);
#[derive(Serialize, Default, Clone)]
pub struct E16v1 { pub a: u64, pub b0: u32, pub b1: u32 }
#[derive(Serialize, Default, Clone)]
pub struct NE16v1(pub Vec<E16v1>);
#[derive(Serialize, Default, Clone)]
pub struct E20v0 { pub a0: u32, pub a1: u32, pub a2: u32, pub a3: u32, pub a4: u32 }
#[derive(Serialize, Default, Clone)]
pub struct NE20v0(pub Vec<E20v0>);
#[derive(Serialize, Default, Clone)]
pub struct E22v0 { pub a0: u16, pub a1: u16, pub a2: u16, pub a3: u16, pub a4: u16, pub a5: u16, pub a6: u16, pub a7: u16, pub a8: u16, pub a9: u16, pub a10: u16 }
#[derive(Serialize, Default, Clone)]
pub struct NE22v0(pub Vec<E22v0>);
#[derive(Serialize, Default, Clone)]
pub struct E24v0 { pub s0: String }
#[derive(Serialize, Default, Clone)]
pub struct NE24v0(pub Vec<E24v0>);
#[derive(Serialize, Default, Clone)]
pub struct E24v1 { pub a: u64, pub b0: u32, pub b1: u32, pub b2: u32, pub b3: u32 }
#[derive(Serialize, Default, Clone)]
pub struct NE24v1(pub Vec<E24v1>);
#[derive(Serialize, Default, Clone)]
pub struct E32v0 { pub s0: String, pub u0: u64 }
#[derive(Serialize, Default, Clone)]
pub struct NE32v0(pub Vec<E32v0>);
#[derive(Serialize, Default, Clone)]
pub struct E32v1 { pub a: u64, pub b0: u32, pub b1: u32, pub b2: u32, pub b3: u32, pub b4: u32, pub b5: u32 }
#[derive(Serialize, Default, Clone)]
pub struct NE32v1(pub Vec<E32v1>);
#[derive(Serialize, Default, Clone)]
pub struct E40v0 { pub s0: String, pub u0: u64, pub u1: u64 }
#[derive(Serialize, Default, Clone)]
pub struct NE40v0(pub Vec<E40v0>);
#[derive(Serialize, Default, Clone)]
pub struct E40v1 { pub a: u64, pub b0: u32, pub b1: u32, pub b2: u32, pub b3: u32, pub b4: u32, pub b5: u32, pub b6: u32, pub b7: u32 }
#[derive(Serialize, Default, Clone)]
pub struct NE40v1(pub Vec<E40v1>);
#[derive(Serialize, Default, Clone)]
pub struct E48v0 { pub s0: String, pub s1: String }
#[derive(Serialize, Default, Clone)]
pub struct NE48v0(pub Vec<E48v0>);
#[derive(Serialize, Default, Clone)]
pub struct E48v1 { pub a: u64, pub b0: u32, pub b1: u32, pub b2: u32, pub b3: u32, pub b4: u32, pub b5: u32, pub b6: u32, pub b7: u32, pub b8: u32, pub b9: u32 }
#[derive(Serialize, Default, Clone)]
pub struct NE48v1(pub Vec<E48v1>);
#[derive(Serialize, Default, Clone)]
pub struct E56v0 { pub s0: String, pub s1: String, pub u0: u64 }
#[derive(Serialize, Default, Clone)]
pub struct NE56v0(pub Vec<E56v0>);
#[derive(Serialize, Default, Clone)]
pub struct E72v0 { pub s0: String, pub s1: String, pub s2: String }
#[derive(Serialize, Default, Clone)]
pub struct NE72v0(pub Vec<E72v0>);
#[derive(Serialize, Default, Clone)]
pub struct E80v0 { pub s0: String, pub s1: String, pub s2: String, pub u0: u64 }
#[derive(Serialize, Default, Clone)]
pub struct NE80v0(pub Vec<E80v0>);
#[derive(Serialize, Default, Clone)]
pub struct E88v0 { pub s0: String, pub s1: String, pub s2: String, pub u0: u64, pub u1: u64 }
#[derive(Serialize, Default, Clone)]
pub struct NE88v0(pub Vec<E88v0>);
#[derive(Serialize, Default, Clone)]
pub struct E152v0 { pub s0: String, pub s1: String, pub s2: String, pub s3: String, pub s4: String, pub s5: String, pub u0: u64 }
#[derive(Serialize, Default, Clone)]
pub struct NE152v0(pub Vec<E152v0>);
#[derive(Serialize, Default, Clone)]
pub struct E168v0 { pub s0: String, pub s1: String, pub s2: String, pub s3: String, pub s4: String, pub s5: String, pub s6: String }
#[derive(Serialize, Default, Clone)]
pub struct NE168v0(pub Vec<E168v0>);
#[derive(Serialize, Default, Clone)]
pub struct E200v0 { pub s0: String, pub s1: String, pub s2: String, pub s3: String, pub s4: String, pub s5: String, pub s6: String, pub s7: String, pub u0: u64 }
#[derive(Serialize, Default, Clone)]
pub struct NE200v0(pub Vec<E200v0>);
#[derive(Serialize, Default, Clone)]
pub struct E208v0 { pub s0: String, pub s1: String, pub s2: String, pub s3: String, pub s4: String, pub s5: String, pub s6: String, pub s7: String, pub u0: u64, pub u1: u64 }
#[derive(Serialize, Default, Clone)]
pub struct NE208v0(pub Vec<E208v0>);
#[derive(Serialize, Default, Clone)]
pub struct E272v0 { pub s0: String, pub s1: String, pub s2: String, pub s3: String, pub s4: String, pub s5: String, pub s6: String, pub s7: String, pub s8: String, pub s9: String, pub s10: String, pub u0: u64 }
#[derive(Serialize, Default, Clone)]
pub struct NE272v0(pub Vec<E272v0>);
#[derive(Serialize, Default, Clone)]
pub struct E288v0 { pub s0: String, pub s1: String, pub s2: String, pub s3: String, pub s4: String, pub s5: String, pub s6: String, pub s7: String, pub s8: String, pub s9: String, pub s10: String, pub s11: String }
#[derive(Serialize, Default, Clone)]
pub struct NE288v0(pub Vec<E288v0>);
#[derive(Serialize, Default, Clone)]
pub struct E344v0 { pub s0: String, pub s1: String, pub s2: String, pub s3: String, pub s4: String, pub s5: String, pub s6: String, pub s7: String, pub s8: String, pub s9: String, pub s10: String, pub s11: String, pub s12: String, pub s13: String, pub u0: u64 }
#[derive(Serialize, Default, Clone)]
pub struct NE344v0(pub Vec<E344v0>);
#[derive(Serialize, Default, Clone)]
pub struct E512v0 { pub s0: String, pub s1: String, pub s2: String, pub s3: String, pub s4: String, pub s5: String, pub s6: String, pub s7: String, pub s8: String, pub s9: String, pub s10: String, pub s11: String, pub s12: String, pub s13: String, pub s14: String, pub s15: String, pub s16: String, pub s17: String, pub s18: String, pub s19: String, pub s20: String, pub u0: u64 }
#[derive(Serialize, Default, Clone)]
pub struct NE512v0(pub Vec<E512v0>);
#[derive(Serialize, Default, Clone)]
pub struct E1296v0 { pub s0: String, pub s1: String, pub s2: String, pub s3: String, pub s4: String, pub s5: String, pub s6: String, pub s7: String, pub s8: String, pub s9: String, pub s10: String, pub s11: String, pub s12: String, pub s13: String, pub s14: String, pub s15: String, pub s16: String, pub s17: String, pub s18: String, pub s19: String, pub s20: String, pub s21: String, pub s22: String, pub s23: String, pub s24: String, pub s25: String, pub s26: String, pub s27: String, pub s28: String, pub s29: String, pub s30: String, pub s31: String, pub s32: String, pub s33: String, pub s34: String, pub s35: String, pub s36: String, pub s37: String, pub s38: String, pub s39: String, pub s40: String, pub s41: String, pub s42: String, pub s43: String, pub s44: String, pub s45: String, pub s46: String, pub s47: String, pub s48: String, pub s49: String, pub s50: String, pub s51: String, pub s52: String, pub s53: String }
#[derive(Serialize, Default, Clone)]
pub struct NE1296v0(pub Vec<E1296v0>);

#[inline(never)]
pub fn run_all() {
    { let v = vec![E16v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE16v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E16v1::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE16v1(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E20v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE20v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E22v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE22v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E24v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE24v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E24v1::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE24v1(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E32v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE32v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E32v1::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE32v1(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E40v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE40v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E40v1::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE40v1(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E48v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE48v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E48v1::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE48v1(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E56v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE56v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E72v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE72v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E80v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE80v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E88v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE88v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E152v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE152v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E168v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE168v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E200v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE200v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E208v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE208v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E272v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE272v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E288v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE288v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E344v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE344v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E512v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE512v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
    { let v = vec![E1296v0::default()];
      let _ = black_box(rmp_serde::to_vec(black_box(&v)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&v)))));
      let n = NE1296v0(v.clone());
      let _ = black_box(rmp_serde::to_vec(black_box(&n)));
      let _ = black_box(rmp_serde::to_vec(black_box(&UnknownLen(std::slice::from_ref(&n)))));
      let _ = black_box(rmp_serde::to_vec(black_box(&v[0]))); }
}

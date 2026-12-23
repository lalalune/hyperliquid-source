// Unrelated monomorphizations. They only give rustc other code sizes when it merges codegen units.
pub fn s0(v: &mut [[u8; 3]]) { v.sort(); }
pub fn s1(v: &mut [[u8; 4]]) { v.sort(); }
pub fn s2(v: &mut [[u8; 5]]) { v.sort(); }
pub fn s3(v: &mut [[u8; 6]]) { v.sort(); }
pub fn s4(v: &mut [[u8; 7]]) { v.sort(); }
pub fn s5(v: &mut [[u8; 8]]) { v.sort(); }
pub fn s6(v: &mut [[u8; 9]]) { v.sort(); }
pub fn s7(v: &mut [[u8; 10]]) { v.sort(); }
pub fn s8(v: &mut [[u8; 11]]) { v.sort(); }
pub fn s9(v: &mut [[u8; 12]]) { v.sort(); }
pub fn s10(v: &mut [[u8; 13]]) { v.sort(); }
pub fn s11(v: &mut [[u8; 14]]) { v.sort(); }
pub fn s12(v: &mut [[u8; 15]]) { v.sort(); }
pub fn s13(v: &mut [[u8; 16]]) { v.sort(); }
pub fn m0(v: &mut std::collections::BTreeMap<[u8; 3], String>, x: [u8; 3]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m1(v: &mut std::collections::BTreeMap<[u8; 4], String>, x: [u8; 4]) { v.insert(x, String::new()); v.remove(&x); }

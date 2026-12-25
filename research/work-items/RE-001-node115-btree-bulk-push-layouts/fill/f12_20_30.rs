// Unrelated monomorphizations. They only give rustc other code sizes when it merges codegen units.
pub fn v0(v: &mut Vec<[u8; 3]>, x: [u8; 3]) -> Vec<[u8; 3]> { v.push(x); v.extend_from_slice(&[x, x]); v.clone() }
pub fn v1(v: &mut Vec<[u8; 4]>, x: [u8; 4]) -> Vec<[u8; 4]> { v.push(x); v.extend_from_slice(&[x, x]); v.clone() }
pub fn v2(v: &mut Vec<[u8; 5]>, x: [u8; 5]) -> Vec<[u8; 5]> { v.push(x); v.extend_from_slice(&[x, x]); v.clone() }
pub fn v3(v: &mut Vec<[u8; 6]>, x: [u8; 6]) -> Vec<[u8; 6]> { v.push(x); v.extend_from_slice(&[x, x]); v.clone() }
pub fn v4(v: &mut Vec<[u8; 7]>, x: [u8; 7]) -> Vec<[u8; 7]> { v.push(x); v.extend_from_slice(&[x, x]); v.clone() }
pub fn v5(v: &mut Vec<[u8; 8]>, x: [u8; 8]) -> Vec<[u8; 8]> { v.push(x); v.extend_from_slice(&[x, x]); v.clone() }
pub fn v6(v: &mut Vec<[u8; 9]>, x: [u8; 9]) -> Vec<[u8; 9]> { v.push(x); v.extend_from_slice(&[x, x]); v.clone() }
pub fn v7(v: &mut Vec<[u8; 10]>, x: [u8; 10]) -> Vec<[u8; 10]> { v.push(x); v.extend_from_slice(&[x, x]); v.clone() }
pub fn v8(v: &mut Vec<[u8; 11]>, x: [u8; 11]) -> Vec<[u8; 11]> { v.push(x); v.extend_from_slice(&[x, x]); v.clone() }
pub fn v9(v: &mut Vec<[u8; 12]>, x: [u8; 12]) -> Vec<[u8; 12]> { v.push(x); v.extend_from_slice(&[x, x]); v.clone() }
pub fn v10(v: &mut Vec<[u8; 13]>, x: [u8; 13]) -> Vec<[u8; 13]> { v.push(x); v.extend_from_slice(&[x, x]); v.clone() }
pub fn v11(v: &mut Vec<[u8; 14]>, x: [u8; 14]) -> Vec<[u8; 14]> { v.push(x); v.extend_from_slice(&[x, x]); v.clone() }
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
pub fn s14(v: &mut [[u8; 17]]) { v.sort(); }
pub fn s15(v: &mut [[u8; 18]]) { v.sort(); }
pub fn s16(v: &mut [[u8; 19]]) { v.sort(); }
pub fn s17(v: &mut [[u8; 20]]) { v.sort(); }
pub fn s18(v: &mut [[u8; 21]]) { v.sort(); }
pub fn s19(v: &mut [[u8; 22]]) { v.sort(); }
pub fn m0(v: &mut std::collections::BTreeMap<[u8; 3], String>, x: [u8; 3]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m1(v: &mut std::collections::BTreeMap<[u8; 4], String>, x: [u8; 4]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m2(v: &mut std::collections::BTreeMap<[u8; 5], String>, x: [u8; 5]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m3(v: &mut std::collections::BTreeMap<[u8; 6], String>, x: [u8; 6]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m4(v: &mut std::collections::BTreeMap<[u8; 7], String>, x: [u8; 7]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m5(v: &mut std::collections::BTreeMap<[u8; 8], String>, x: [u8; 8]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m6(v: &mut std::collections::BTreeMap<[u8; 9], String>, x: [u8; 9]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m7(v: &mut std::collections::BTreeMap<[u8; 10], String>, x: [u8; 10]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m8(v: &mut std::collections::BTreeMap<[u8; 11], String>, x: [u8; 11]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m9(v: &mut std::collections::BTreeMap<[u8; 12], String>, x: [u8; 12]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m10(v: &mut std::collections::BTreeMap<[u8; 13], String>, x: [u8; 13]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m11(v: &mut std::collections::BTreeMap<[u8; 14], String>, x: [u8; 14]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m12(v: &mut std::collections::BTreeMap<[u8; 15], String>, x: [u8; 15]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m13(v: &mut std::collections::BTreeMap<[u8; 16], String>, x: [u8; 16]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m14(v: &mut std::collections::BTreeMap<[u8; 17], String>, x: [u8; 17]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m15(v: &mut std::collections::BTreeMap<[u8; 18], String>, x: [u8; 18]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m16(v: &mut std::collections::BTreeMap<[u8; 19], String>, x: [u8; 19]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m17(v: &mut std::collections::BTreeMap<[u8; 20], String>, x: [u8; 20]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m18(v: &mut std::collections::BTreeMap<[u8; 21], String>, x: [u8; 21]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m19(v: &mut std::collections::BTreeMap<[u8; 22], String>, x: [u8; 22]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m20(v: &mut std::collections::BTreeMap<[u8; 23], String>, x: [u8; 23]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m21(v: &mut std::collections::BTreeMap<[u8; 24], String>, x: [u8; 24]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m22(v: &mut std::collections::BTreeMap<[u8; 25], String>, x: [u8; 25]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m23(v: &mut std::collections::BTreeMap<[u8; 26], String>, x: [u8; 26]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m24(v: &mut std::collections::BTreeMap<[u8; 27], String>, x: [u8; 27]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m25(v: &mut std::collections::BTreeMap<[u8; 28], String>, x: [u8; 28]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m26(v: &mut std::collections::BTreeMap<[u8; 29], String>, x: [u8; 29]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m27(v: &mut std::collections::BTreeMap<[u8; 30], String>, x: [u8; 30]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m28(v: &mut std::collections::BTreeMap<[u8; 31], String>, x: [u8; 31]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m29(v: &mut std::collections::BTreeMap<[u8; 32], String>, x: [u8; 32]) { v.insert(x, String::new()); v.remove(&x); }

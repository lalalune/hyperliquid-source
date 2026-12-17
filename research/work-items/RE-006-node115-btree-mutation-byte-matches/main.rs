// MIT. Independent probe: BTreeMap mutation, split, append, retain, drain and iteration
// helpers for the key/value layouts observed in node #115 (one module per layout).
use std::collections::BTreeMap; use std::hint::black_box;
pub struct V0(pub [u32; 5]); type M0 = BTreeMap<u64, V0>;
#[inline(never)] pub fn ins0(m: &mut M0, x: u64) -> bool { m.insert(x, V0(black_box(unsafe { std::mem::zeroed() }))).is_some() }
#[inline(never)] pub fn pf0(m: &mut M0) -> bool { m.pop_first().is_some() }
#[inline(never)] pub fn pl0(m: &mut M0) -> bool { m.pop_last().is_some() }
#[inline(never)] pub fn so0(m: &mut M0, x: u64) -> M0 { m.split_off(&x) }
#[inline(never)] pub fn ap0(m: &mut M0, o: &mut M0) { m.append(o) }
#[inline(never)] pub fn dp0(m: M0) { drop(m) }
#[inline(never)] pub fn cl0(m: &mut M0) { m.clear() }
#[inline(never)] pub fn rt0(m: &mut M0, x: u64) { m.retain(|k, _| *k != x) }
#[inline(never)] pub fn rg0(m: &M0, x: u64) -> usize { m.range(x..).count() }
#[inline(never)] pub fn it0(m: &M0) -> usize { m.iter().count() }
#[inline(never)] pub fn iv0(m: M0) -> usize { m.into_iter().count() }
#[inline(never)] pub fn ek0(m: &mut M0, x: u64) -> bool { matches!(m.entry(x), std::collections::btree_map::Entry::Occupied(_)) }

pub struct V1(pub [u64; 4]); type M1 = BTreeMap<u64, V1>;
#[inline(never)] pub fn ins1(m: &mut M1, x: u64) -> bool { m.insert(x, V1(black_box(unsafe { std::mem::zeroed() }))).is_some() }
#[inline(never)] pub fn pf1(m: &mut M1) -> bool { m.pop_first().is_some() }
#[inline(never)] pub fn pl1(m: &mut M1) -> bool { m.pop_last().is_some() }
#[inline(never)] pub fn so1(m: &mut M1, x: u64) -> M1 { m.split_off(&x) }
#[inline(never)] pub fn ap1(m: &mut M1, o: &mut M1) { m.append(o) }
#[inline(never)] pub fn dp1(m: M1) { drop(m) }
#[inline(never)] pub fn cl1(m: &mut M1) { m.clear() }
#[inline(never)] pub fn rt1(m: &mut M1, x: u64) { m.retain(|k, _| *k != x) }
#[inline(never)] pub fn rg1(m: &M1, x: u64) -> usize { m.range(x..).count() }
#[inline(never)] pub fn it1(m: &M1) -> usize { m.iter().count() }
#[inline(never)] pub fn iv1(m: M1) -> usize { m.into_iter().count() }
#[inline(never)] pub fn ek1(m: &mut M1, x: u64) -> bool { matches!(m.entry(x), std::collections::btree_map::Entry::Occupied(_)) }

pub struct V2(pub [u32; 8]); type M2 = BTreeMap<u64, V2>;
#[inline(never)] pub fn ins2(m: &mut M2, x: u64) -> bool { m.insert(x, V2(black_box(unsafe { std::mem::zeroed() }))).is_some() }
#[inline(never)] pub fn pf2(m: &mut M2) -> bool { m.pop_first().is_some() }
#[inline(never)] pub fn pl2(m: &mut M2) -> bool { m.pop_last().is_some() }
#[inline(never)] pub fn so2(m: &mut M2, x: u64) -> M2 { m.split_off(&x) }
#[inline(never)] pub fn ap2(m: &mut M2, o: &mut M2) { m.append(o) }
#[inline(never)] pub fn dp2(m: M2) { drop(m) }
#[inline(never)] pub fn cl2(m: &mut M2) { m.clear() }
#[inline(never)] pub fn rt2(m: &mut M2, x: u64) { m.retain(|k, _| *k != x) }
#[inline(never)] pub fn rg2(m: &M2, x: u64) -> usize { m.range(x..).count() }
#[inline(never)] pub fn it2(m: &M2) -> usize { m.iter().count() }
#[inline(never)] pub fn iv2(m: M2) -> usize { m.into_iter().count() }
#[inline(never)] pub fn ek2(m: &mut M2, x: u64) -> bool { matches!(m.entry(x), std::collections::btree_map::Entry::Occupied(_)) }

pub struct V3(pub [u64; 6]); type M3 = BTreeMap<u64, V3>;
#[inline(never)] pub fn ins3(m: &mut M3, x: u64) -> bool { m.insert(x, V3(black_box(unsafe { std::mem::zeroed() }))).is_some() }
#[inline(never)] pub fn pf3(m: &mut M3) -> bool { m.pop_first().is_some() }
#[inline(never)] pub fn pl3(m: &mut M3) -> bool { m.pop_last().is_some() }
#[inline(never)] pub fn so3(m: &mut M3, x: u64) -> M3 { m.split_off(&x) }
#[inline(never)] pub fn ap3(m: &mut M3, o: &mut M3) { m.append(o) }
#[inline(never)] pub fn dp3(m: M3) { drop(m) }
#[inline(never)] pub fn cl3(m: &mut M3) { m.clear() }
#[inline(never)] pub fn rt3(m: &mut M3, x: u64) { m.retain(|k, _| *k != x) }
#[inline(never)] pub fn rg3(m: &M3, x: u64) -> usize { m.range(x..).count() }
#[inline(never)] pub fn it3(m: &M3) -> usize { m.iter().count() }
#[inline(never)] pub fn iv3(m: M3) -> usize { m.into_iter().count() }
#[inline(never)] pub fn ek3(m: &mut M3, x: u64) -> bool { matches!(m.entry(x), std::collections::btree_map::Entry::Occupied(_)) }

pub struct V4(pub [u32; 12]); type M4 = BTreeMap<u64, V4>;
#[inline(never)] pub fn ins4(m: &mut M4, x: u64) -> bool { m.insert(x, V4(black_box(unsafe { std::mem::zeroed() }))).is_some() }
#[inline(never)] pub fn pf4(m: &mut M4) -> bool { m.pop_first().is_some() }
#[inline(never)] pub fn pl4(m: &mut M4) -> bool { m.pop_last().is_some() }
#[inline(never)] pub fn so4(m: &mut M4, x: u64) -> M4 { m.split_off(&x) }
#[inline(never)] pub fn ap4(m: &mut M4, o: &mut M4) { m.append(o) }
#[inline(never)] pub fn dp4(m: M4) { drop(m) }
#[inline(never)] pub fn cl4(m: &mut M4) { m.clear() }
#[inline(never)] pub fn rt4(m: &mut M4, x: u64) { m.retain(|k, _| *k != x) }
#[inline(never)] pub fn rg4(m: &M4, x: u64) -> usize { m.range(x..).count() }
#[inline(never)] pub fn it4(m: &M4) -> usize { m.iter().count() }
#[inline(never)] pub fn iv4(m: M4) -> usize { m.into_iter().count() }
#[inline(never)] pub fn ek4(m: &mut M4, x: u64) -> bool { matches!(m.entry(x), std::collections::btree_map::Entry::Occupied(_)) }

pub struct V5(pub [u64; 8]); type M5 = BTreeMap<u64, V5>;
#[inline(never)] pub fn ins5(m: &mut M5, x: u64) -> bool { m.insert(x, V5(black_box(unsafe { std::mem::zeroed() }))).is_some() }
#[inline(never)] pub fn pf5(m: &mut M5) -> bool { m.pop_first().is_some() }
#[inline(never)] pub fn pl5(m: &mut M5) -> bool { m.pop_last().is_some() }
#[inline(never)] pub fn so5(m: &mut M5, x: u64) -> M5 { m.split_off(&x) }
#[inline(never)] pub fn ap5(m: &mut M5, o: &mut M5) { m.append(o) }
#[inline(never)] pub fn dp5(m: M5) { drop(m) }
#[inline(never)] pub fn cl5(m: &mut M5) { m.clear() }
#[inline(never)] pub fn rt5(m: &mut M5, x: u64) { m.retain(|k, _| *k != x) }
#[inline(never)] pub fn rg5(m: &M5, x: u64) -> usize { m.range(x..).count() }
#[inline(never)] pub fn it5(m: &M5) -> usize { m.iter().count() }
#[inline(never)] pub fn iv5(m: M5) -> usize { m.into_iter().count() }
#[inline(never)] pub fn ek5(m: &mut M5, x: u64) -> bool { matches!(m.entry(x), std::collections::btree_map::Entry::Occupied(_)) }

pub struct V6(pub [u32; 18]); type M6 = BTreeMap<u64, V6>;
#[inline(never)] pub fn ins6(m: &mut M6, x: u64) -> bool { m.insert(x, V6(black_box(unsafe { std::mem::zeroed() }))).is_some() }
#[inline(never)] pub fn pf6(m: &mut M6) -> bool { m.pop_first().is_some() }
#[inline(never)] pub fn pl6(m: &mut M6) -> bool { m.pop_last().is_some() }
#[inline(never)] pub fn so6(m: &mut M6, x: u64) -> M6 { m.split_off(&x) }
#[inline(never)] pub fn ap6(m: &mut M6, o: &mut M6) { m.append(o) }
#[inline(never)] pub fn dp6(m: M6) { drop(m) }
#[inline(never)] pub fn cl6(m: &mut M6) { m.clear() }
#[inline(never)] pub fn rt6(m: &mut M6, x: u64) { m.retain(|k, _| *k != x) }
#[inline(never)] pub fn rg6(m: &M6, x: u64) -> usize { m.range(x..).count() }
#[inline(never)] pub fn it6(m: &M6) -> usize { m.iter().count() }
#[inline(never)] pub fn iv6(m: M6) -> usize { m.into_iter().count() }
#[inline(never)] pub fn ek6(m: &mut M6, x: u64) -> bool { matches!(m.entry(x), std::collections::btree_map::Entry::Occupied(_)) }

pub struct V7(pub [u64; 9]); type M7 = BTreeMap<u64, V7>;
#[inline(never)] pub fn ins7(m: &mut M7, x: u64) -> bool { m.insert(x, V7(black_box(unsafe { std::mem::zeroed() }))).is_some() }
#[inline(never)] pub fn pf7(m: &mut M7) -> bool { m.pop_first().is_some() }
#[inline(never)] pub fn pl7(m: &mut M7) -> bool { m.pop_last().is_some() }
#[inline(never)] pub fn so7(m: &mut M7, x: u64) -> M7 { m.split_off(&x) }
#[inline(never)] pub fn ap7(m: &mut M7, o: &mut M7) { m.append(o) }
#[inline(never)] pub fn dp7(m: M7) { drop(m) }
#[inline(never)] pub fn cl7(m: &mut M7) { m.clear() }
#[inline(never)] pub fn rt7(m: &mut M7, x: u64) { m.retain(|k, _| *k != x) }
#[inline(never)] pub fn rg7(m: &M7, x: u64) -> usize { m.range(x..).count() }
#[inline(never)] pub fn it7(m: &M7) -> usize { m.iter().count() }
#[inline(never)] pub fn iv7(m: M7) -> usize { m.into_iter().count() }
#[inline(never)] pub fn ek7(m: &mut M7, x: u64) -> bool { matches!(m.entry(x), std::collections::btree_map::Entry::Occupied(_)) }

pub struct V8(pub [u32; 2]); type M8 = BTreeMap<u64, V8>;
#[inline(never)] pub fn ins8(m: &mut M8, x: u64) -> bool { m.insert(x, V8(black_box(unsafe { std::mem::zeroed() }))).is_some() }
#[inline(never)] pub fn pf8(m: &mut M8) -> bool { m.pop_first().is_some() }
#[inline(never)] pub fn pl8(m: &mut M8) -> bool { m.pop_last().is_some() }
#[inline(never)] pub fn so8(m: &mut M8, x: u64) -> M8 { m.split_off(&x) }
#[inline(never)] pub fn ap8(m: &mut M8, o: &mut M8) { m.append(o) }
#[inline(never)] pub fn dp8(m: M8) { drop(m) }
#[inline(never)] pub fn cl8(m: &mut M8) { m.clear() }
#[inline(never)] pub fn rt8(m: &mut M8, x: u64) { m.retain(|k, _| *k != x) }
#[inline(never)] pub fn rg8(m: &M8, x: u64) -> usize { m.range(x..).count() }
#[inline(never)] pub fn it8(m: &M8) -> usize { m.iter().count() }
#[inline(never)] pub fn iv8(m: M8) -> usize { m.into_iter().count() }
#[inline(never)] pub fn ek8(m: &mut M8, x: u64) -> bool { matches!(m.entry(x), std::collections::btree_map::Entry::Occupied(_)) }

pub struct V9(pub u64); type M9 = BTreeMap<u64, V9>;
#[inline(never)] pub fn ins9(m: &mut M9, x: u64) -> bool { m.insert(x, V9(black_box(unsafe { std::mem::zeroed() }))).is_some() }
#[inline(never)] pub fn pf9(m: &mut M9) -> bool { m.pop_first().is_some() }
#[inline(never)] pub fn pl9(m: &mut M9) -> bool { m.pop_last().is_some() }
#[inline(never)] pub fn so9(m: &mut M9, x: u64) -> M9 { m.split_off(&x) }
#[inline(never)] pub fn ap9(m: &mut M9, o: &mut M9) { m.append(o) }
#[inline(never)] pub fn dp9(m: M9) { drop(m) }
#[inline(never)] pub fn cl9(m: &mut M9) { m.clear() }
#[inline(never)] pub fn rt9(m: &mut M9, x: u64) { m.retain(|k, _| *k != x) }
#[inline(never)] pub fn rg9(m: &M9, x: u64) -> usize { m.range(x..).count() }
#[inline(never)] pub fn it9(m: &M9) -> usize { m.iter().count() }
#[inline(never)] pub fn iv9(m: M9) -> usize { m.into_iter().count() }
#[inline(never)] pub fn ek9(m: &mut M9, x: u64) -> bool { matches!(m.entry(x), std::collections::btree_map::Entry::Occupied(_)) }

pub struct V10(pub [u32; 3]); type M10 = BTreeMap<u64, V10>;
#[inline(never)] pub fn ins10(m: &mut M10, x: u64) -> bool { m.insert(x, V10(black_box(unsafe { std::mem::zeroed() }))).is_some() }
#[inline(never)] pub fn pf10(m: &mut M10) -> bool { m.pop_first().is_some() }
#[inline(never)] pub fn pl10(m: &mut M10) -> bool { m.pop_last().is_some() }
#[inline(never)] pub fn so10(m: &mut M10, x: u64) -> M10 { m.split_off(&x) }
#[inline(never)] pub fn ap10(m: &mut M10, o: &mut M10) { m.append(o) }
#[inline(never)] pub fn dp10(m: M10) { drop(m) }
#[inline(never)] pub fn cl10(m: &mut M10) { m.clear() }
#[inline(never)] pub fn rt10(m: &mut M10, x: u64) { m.retain(|k, _| *k != x) }
#[inline(never)] pub fn rg10(m: &M10, x: u64) -> usize { m.range(x..).count() }
#[inline(never)] pub fn it10(m: &M10) -> usize { m.iter().count() }
#[inline(never)] pub fn iv10(m: M10) -> usize { m.into_iter().count() }
#[inline(never)] pub fn ek10(m: &mut M10, x: u64) -> bool { matches!(m.entry(x), std::collections::btree_map::Entry::Occupied(_)) }

pub struct V11(pub [u64; 2]); type M11 = BTreeMap<i32, V11>;
#[inline(never)] pub fn ins11(m: &mut M11, x: i32) -> bool { m.insert(x, V11(black_box(unsafe { std::mem::zeroed() }))).is_some() }
#[inline(never)] pub fn pf11(m: &mut M11) -> bool { m.pop_first().is_some() }
#[inline(never)] pub fn pl11(m: &mut M11) -> bool { m.pop_last().is_some() }
#[inline(never)] pub fn so11(m: &mut M11, x: i32) -> M11 { m.split_off(&x) }
#[inline(never)] pub fn ap11(m: &mut M11, o: &mut M11) { m.append(o) }
#[inline(never)] pub fn dp11(m: M11) { drop(m) }
#[inline(never)] pub fn cl11(m: &mut M11) { m.clear() }
#[inline(never)] pub fn rt11(m: &mut M11, x: i32) { m.retain(|k, _| *k != x) }
#[inline(never)] pub fn rg11(m: &M11, x: i32) -> usize { m.range(x..).count() }
#[inline(never)] pub fn it11(m: &M11) -> usize { m.iter().count() }
#[inline(never)] pub fn iv11(m: M11) -> usize { m.into_iter().count() }
#[inline(never)] pub fn ek11(m: &mut M11, x: i32) -> bool { matches!(m.entry(x), std::collections::btree_map::Entry::Occupied(_)) }

pub struct V12(pub [u64; 22]); type M12 = BTreeMap<u64, V12>;
#[inline(never)] pub fn ins12(m: &mut M12, x: u64) -> bool { m.insert(x, V12(black_box(unsafe { std::mem::zeroed() }))).is_some() }
#[inline(never)] pub fn pf12(m: &mut M12) -> bool { m.pop_first().is_some() }
#[inline(never)] pub fn pl12(m: &mut M12) -> bool { m.pop_last().is_some() }
#[inline(never)] pub fn so12(m: &mut M12, x: u64) -> M12 { m.split_off(&x) }
#[inline(never)] pub fn ap12(m: &mut M12, o: &mut M12) { m.append(o) }
#[inline(never)] pub fn dp12(m: M12) { drop(m) }
#[inline(never)] pub fn cl12(m: &mut M12) { m.clear() }
#[inline(never)] pub fn rt12(m: &mut M12, x: u64) { m.retain(|k, _| *k != x) }
#[inline(never)] pub fn rg12(m: &M12, x: u64) -> usize { m.range(x..).count() }
#[inline(never)] pub fn it12(m: &M12) -> usize { m.iter().count() }
#[inline(never)] pub fn iv12(m: M12) -> usize { m.into_iter().count() }
#[inline(never)] pub fn ek12(m: &mut M12, x: u64) -> bool { matches!(m.entry(x), std::collections::btree_map::Entry::Occupied(_)) }

pub struct V13(pub [u64; 8]); type M13 = BTreeMap<u32, V13>;
#[inline(never)] pub fn ins13(m: &mut M13, x: u32) -> bool { m.insert(x, V13(black_box(unsafe { std::mem::zeroed() }))).is_some() }
#[inline(never)] pub fn pf13(m: &mut M13) -> bool { m.pop_first().is_some() }
#[inline(never)] pub fn pl13(m: &mut M13) -> bool { m.pop_last().is_some() }
#[inline(never)] pub fn so13(m: &mut M13, x: u32) -> M13 { m.split_off(&x) }
#[inline(never)] pub fn ap13(m: &mut M13, o: &mut M13) { m.append(o) }
#[inline(never)] pub fn dp13(m: M13) { drop(m) }
#[inline(never)] pub fn cl13(m: &mut M13) { m.clear() }
#[inline(never)] pub fn rt13(m: &mut M13, x: u32) { m.retain(|k, _| *k != x) }
#[inline(never)] pub fn rg13(m: &M13, x: u32) -> usize { m.range(x..).count() }
#[inline(never)] pub fn it13(m: &M13) -> usize { m.iter().count() }
#[inline(never)] pub fn iv13(m: M13) -> usize { m.into_iter().count() }
#[inline(never)] pub fn ek13(m: &mut M13, x: u32) -> bool { matches!(m.entry(x), std::collections::btree_map::Entry::Occupied(_)) }

fn main() { let n = std::env::args().count() as u8 * 50; { let mut m = M0::new(); for j in 0..n { ins0(&mut m, j as u64); } let mut o = so0(&mut m, 7); ap0(&mut m, &mut o); rt0(&mut m, 9); println!("{}{}{}{}{}", pf0(&mut m), pl0(&mut m), rg0(&m, 3), it0(&m), ek0(&mut m, 4)); let m2 = M0::new(); dp0(m2); let mut m3 = M0::new(); ins0(&mut m3, 1); cl0(&mut m3); println!("{}", iv0(m)); } { let mut m = M1::new(); for j in 0..n { ins1(&mut m, j as u64); } let mut o = so1(&mut m, 7); ap1(&mut m, &mut o); rt1(&mut m, 9); println!("{}{}{}{}{}", pf1(&mut m), pl1(&mut m), rg1(&m, 3), it1(&m), ek1(&mut m, 4)); let m2 = M1::new(); dp1(m2); let mut m3 = M1::new(); ins1(&mut m3, 1); cl1(&mut m3); println!("{}", iv1(m)); } { let mut m = M2::new(); for j in 0..n { ins2(&mut m, j as u64); } let mut o = so2(&mut m, 7); ap2(&mut m, &mut o); rt2(&mut m, 9); println!("{}{}{}{}{}", pf2(&mut m), pl2(&mut m), rg2(&m, 3), it2(&m), ek2(&mut m, 4)); let m2 = M2::new(); dp2(m2); let mut m3 = M2::new(); ins2(&mut m3, 1); cl2(&mut m3); println!("{}", iv2(m)); } { let mut m = M3::new(); for j in 0..n { ins3(&mut m, j as u64); } let mut o = so3(&mut m, 7); ap3(&mut m, &mut o); rt3(&mut m, 9); println!("{}{}{}{}{}", pf3(&mut m), pl3(&mut m), rg3(&m, 3), it3(&m), ek3(&mut m, 4)); let m2 = M3::new(); dp3(m2); let mut m3 = M3::new(); ins3(&mut m3, 1); cl3(&mut m3); println!("{}", iv3(m)); } { let mut m = M4::new(); for j in 0..n { ins4(&mut m, j as u64); } let mut o = so4(&mut m, 7); ap4(&mut m, &mut o); rt4(&mut m, 9); println!("{}{}{}{}{}", pf4(&mut m), pl4(&mut m), rg4(&m, 3), it4(&m), ek4(&mut m, 4)); let m2 = M4::new(); dp4(m2); let mut m3 = M4::new(); ins4(&mut m3, 1); cl4(&mut m3); println!("{}", iv4(m)); } { let mut m = M5::new(); for j in 0..n { ins5(&mut m, j as u64); } let mut o = so5(&mut m, 7); ap5(&mut m, &mut o); rt5(&mut m, 9); println!("{}{}{}{}{}", pf5(&mut m), pl5(&mut m), rg5(&m, 3), it5(&m), ek5(&mut m, 4)); let m2 = M5::new(); dp5(m2); let mut m3 = M5::new(); ins5(&mut m3, 1); cl5(&mut m3); println!("{}", iv5(m)); } { let mut m = M6::new(); for j in 0..n { ins6(&mut m, j as u64); } let mut o = so6(&mut m, 7); ap6(&mut m, &mut o); rt6(&mut m, 9); println!("{}{}{}{}{}", pf6(&mut m), pl6(&mut m), rg6(&m, 3), it6(&m), ek6(&mut m, 4)); let m2 = M6::new(); dp6(m2); let mut m3 = M6::new(); ins6(&mut m3, 1); cl6(&mut m3); println!("{}", iv6(m)); } { let mut m = M7::new(); for j in 0..n { ins7(&mut m, j as u64); } let mut o = so7(&mut m, 7); ap7(&mut m, &mut o); rt7(&mut m, 9); println!("{}{}{}{}{}", pf7(&mut m), pl7(&mut m), rg7(&m, 3), it7(&m), ek7(&mut m, 4)); let m2 = M7::new(); dp7(m2); let mut m3 = M7::new(); ins7(&mut m3, 1); cl7(&mut m3); println!("{}", iv7(m)); } { let mut m = M8::new(); for j in 0..n { ins8(&mut m, j as u64); } let mut o = so8(&mut m, 7); ap8(&mut m, &mut o); rt8(&mut m, 9); println!("{}{}{}{}{}", pf8(&mut m), pl8(&mut m), rg8(&m, 3), it8(&m), ek8(&mut m, 4)); let m2 = M8::new(); dp8(m2); let mut m3 = M8::new(); ins8(&mut m3, 1); cl8(&mut m3); println!("{}", iv8(m)); } { let mut m = M9::new(); for j in 0..n { ins9(&mut m, j as u64); } let mut o = so9(&mut m, 7); ap9(&mut m, &mut o); rt9(&mut m, 9); println!("{}{}{}{}{}", pf9(&mut m), pl9(&mut m), rg9(&m, 3), it9(&m), ek9(&mut m, 4)); let m2 = M9::new(); dp9(m2); let mut m3 = M9::new(); ins9(&mut m3, 1); cl9(&mut m3); println!("{}", iv9(m)); } { let mut m = M10::new(); for j in 0..n { ins10(&mut m, j as u64); } let mut o = so10(&mut m, 7); ap10(&mut m, &mut o); rt10(&mut m, 9); println!("{}{}{}{}{}", pf10(&mut m), pl10(&mut m), rg10(&m, 3), it10(&m), ek10(&mut m, 4)); let m2 = M10::new(); dp10(m2); let mut m3 = M10::new(); ins10(&mut m3, 1); cl10(&mut m3); println!("{}", iv10(m)); } { let mut m = M11::new(); for j in 0..n { ins11(&mut m, j as i32); } let mut o = so11(&mut m, 7); ap11(&mut m, &mut o); rt11(&mut m, 9); println!("{}{}{}{}{}", pf11(&mut m), pl11(&mut m), rg11(&m, 3), it11(&m), ek11(&mut m, 4)); let m2 = M11::new(); dp11(m2); let mut m3 = M11::new(); ins11(&mut m3, 1); cl11(&mut m3); println!("{}", iv11(m)); } { let mut m = M12::new(); for j in 0..n { ins12(&mut m, j as u64); } let mut o = so12(&mut m, 7); ap12(&mut m, &mut o); rt12(&mut m, 9); println!("{}{}{}{}{}", pf12(&mut m), pl12(&mut m), rg12(&m, 3), it12(&m), ek12(&mut m, 4)); let m2 = M12::new(); dp12(m2); let mut m3 = M12::new(); ins12(&mut m3, 1); cl12(&mut m3); println!("{}", iv12(m)); } { let mut m = M13::new(); for j in 0..n { ins13(&mut m, j as u32); } let mut o = so13(&mut m, 7); ap13(&mut m, &mut o); rt13(&mut m, 9); println!("{}{}{}{}{}", pf13(&mut m), pl13(&mut m), rg13(&m, 3), it13(&m), ek13(&mut m, 4)); let m2 = M13::new(); dp13(m2); let mut m3 = M13::new(); ins13(&mut m3, 1); cl13(&mut m3); println!("{}", iv13(m)); } }

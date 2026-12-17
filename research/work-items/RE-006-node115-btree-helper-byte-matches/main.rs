// MIT. Independent probe: one alloc BTreeMap search_tree monomorphization per
// (key, value-layout) pair observed in node #115. Only the key type and the
// value size/alignment reach the search body (through node field offsets).
use std::collections::BTreeMap;
use std::hint::black_box;
pub struct Va(pub [u32; 5]);
/// search_tree caller for BTreeMap<u64, [u32; 5]>
#[inline(never)] pub fn get_a(m: &BTreeMap<u64, Va>, x: u64) -> bool { m.get(&x).is_some() }
/// search_tree caller for BTreeMap<u64, [u32; 5]>
#[inline(never)] pub fn contains_a(m: &BTreeMap<u64, Va>, x: u64) -> bool { m.contains_key(&x) }
#[inline(never)] pub fn remove_a(m: &mut BTreeMap<u64, Va>, x: u64) -> bool { m.remove(&x).is_some() }
pub struct Vb(pub [u64; 4]);
/// search_tree caller for BTreeMap<u64, [u64; 4]>
#[inline(never)] pub fn get_b(m: &BTreeMap<u64, Vb>, x: u64) -> bool { m.get(&x).is_some() }
/// search_tree caller for BTreeMap<u64, [u64; 4]>
#[inline(never)] pub fn contains_b(m: &BTreeMap<u64, Vb>, x: u64) -> bool { m.contains_key(&x) }
#[inline(never)] pub fn remove_b(m: &mut BTreeMap<u64, Vb>, x: u64) -> bool { m.remove(&x).is_some() }
pub struct Vc(pub [u64; 6]);
/// search_tree caller for BTreeMap<u64, [u64; 6]>
#[inline(never)] pub fn get_c(m: &BTreeMap<u64, Vc>, x: u64) -> bool { m.get(&x).is_some() }
/// search_tree caller for BTreeMap<u64, [u64; 6]>
#[inline(never)] pub fn contains_c(m: &BTreeMap<u64, Vc>, x: u64) -> bool { m.contains_key(&x) }
#[inline(never)] pub fn remove_c(m: &mut BTreeMap<u64, Vc>, x: u64) -> bool { m.remove(&x).is_some() }
pub struct Vd(pub [u64; 8]);
/// search_tree caller for BTreeMap<u64, [u64; 8]>
#[inline(never)] pub fn get_d(m: &BTreeMap<u64, Vd>, x: u64) -> bool { m.get(&x).is_some() }
/// search_tree caller for BTreeMap<u64, [u64; 8]>
#[inline(never)] pub fn contains_d(m: &BTreeMap<u64, Vd>, x: u64) -> bool { m.contains_key(&x) }
#[inline(never)] pub fn remove_d(m: &mut BTreeMap<u64, Vd>, x: u64) -> bool { m.remove(&x).is_some() }
pub struct Ve(pub [u32; 18]);
/// search_tree caller for BTreeMap<u64, [u32; 18]>
#[inline(never)] pub fn get_e(m: &BTreeMap<u64, Ve>, x: u64) -> bool { m.get(&x).is_some() }
/// search_tree caller for BTreeMap<u64, [u32; 18]>
#[inline(never)] pub fn contains_e(m: &BTreeMap<u64, Ve>, x: u64) -> bool { m.contains_key(&x) }
#[inline(never)] pub fn remove_e(m: &mut BTreeMap<u64, Ve>, x: u64) -> bool { m.remove(&x).is_some() }
pub struct Vf(pub [u32; 2]);
/// search_tree caller for BTreeMap<u64, [u32; 2]>
#[inline(never)] pub fn get_f(m: &BTreeMap<u64, Vf>, x: u64) -> bool { m.get(&x).is_some() }
/// search_tree caller for BTreeMap<u64, [u32; 2]>
#[inline(never)] pub fn contains_f(m: &BTreeMap<u64, Vf>, x: u64) -> bool { m.contains_key(&x) }
#[inline(never)] pub fn remove_f(m: &mut BTreeMap<u64, Vf>, x: u64) -> bool { m.remove(&x).is_some() }
pub struct Vg(pub [u32; 3]);
/// search_tree caller for BTreeMap<u64, [u32; 3]>
#[inline(never)] pub fn get_g(m: &BTreeMap<u64, Vg>, x: u64) -> bool { m.get(&x).is_some() }
/// search_tree caller for BTreeMap<u64, [u32; 3]>
#[inline(never)] pub fn contains_g(m: &BTreeMap<u64, Vg>, x: u64) -> bool { m.contains_key(&x) }
#[inline(never)] pub fn remove_g(m: &mut BTreeMap<u64, Vg>, x: u64) -> bool { m.remove(&x).is_some() }
pub struct Vh(pub [u64; 2]);
/// search_tree caller for BTreeMap<i32, [u64; 2]>
#[inline(never)] pub fn get_h(m: &BTreeMap<i32, Vh>, x: i32) -> bool { m.get(&x).is_some() }
/// search_tree caller for BTreeMap<i32, [u64; 2]>
#[inline(never)] pub fn contains_h(m: &BTreeMap<i32, Vh>, x: i32) -> bool { m.contains_key(&x) }
#[inline(never)] pub fn remove_h(m: &mut BTreeMap<i32, Vh>, x: i32) -> bool { m.remove(&x).is_some() }
pub struct Vi(pub [u64; 22]);
/// search_tree caller for BTreeMap<u64, [u64; 22]>
#[inline(never)] pub fn get_i(m: &BTreeMap<u64, Vi>, x: u64) -> bool { m.get(&x).is_some() }
/// search_tree caller for BTreeMap<u64, [u64; 22]>
#[inline(never)] pub fn contains_i(m: &BTreeMap<u64, Vi>, x: u64) -> bool { m.contains_key(&x) }
#[inline(never)] pub fn remove_i(m: &mut BTreeMap<u64, Vi>, x: u64) -> bool { m.remove(&x).is_some() }
pub struct Vj(pub [u64; 8]);
/// search_tree caller for BTreeMap<u32, [u64; 8]>
#[inline(never)] pub fn get_j(m: &BTreeMap<u32, Vj>, x: u32) -> bool { m.get(&x).is_some() }
/// search_tree caller for BTreeMap<u32, [u64; 8]>
#[inline(never)] pub fn contains_j(m: &BTreeMap<u32, Vj>, x: u32) -> bool { m.contains_key(&x) }
#[inline(never)] pub fn remove_j(m: &mut BTreeMap<u32, Vj>, x: u32) -> bool { m.remove(&x).is_some() }
fn main() {
    let n = std::env::args().count() as u8 * 50;
    { let mut m: BTreeMap<u64, Va> = BTreeMap::new(); for j in 0..n { m.insert(j as u64, Va(black_box(Default::default()))); } println!("{} {} {}", get_a(&m, n as u64), contains_a(&m, 3), remove_a(&mut m, 2)); }
    { let mut m: BTreeMap<u64, Vb> = BTreeMap::new(); for j in 0..n { m.insert(j as u64, Vb(black_box(Default::default()))); } println!("{} {} {}", get_b(&m, n as u64), contains_b(&m, 3), remove_b(&mut m, 2)); }
    { let mut m: BTreeMap<u64, Vc> = BTreeMap::new(); for j in 0..n { m.insert(j as u64, Vc(black_box(Default::default()))); } println!("{} {} {}", get_c(&m, n as u64), contains_c(&m, 3), remove_c(&mut m, 2)); }
    { let mut m: BTreeMap<u64, Vd> = BTreeMap::new(); for j in 0..n { m.insert(j as u64, Vd(black_box(Default::default()))); } println!("{} {} {}", get_d(&m, n as u64), contains_d(&m, 3), remove_d(&mut m, 2)); }
    { let mut m: BTreeMap<u64, Ve> = BTreeMap::new(); for j in 0..n { m.insert(j as u64, Ve(black_box(Default::default()))); } println!("{} {} {}", get_e(&m, n as u64), contains_e(&m, 3), remove_e(&mut m, 2)); }
    { let mut m: BTreeMap<u64, Vf> = BTreeMap::new(); for j in 0..n { m.insert(j as u64, Vf(black_box(Default::default()))); } println!("{} {} {}", get_f(&m, n as u64), contains_f(&m, 3), remove_f(&mut m, 2)); }
    { let mut m: BTreeMap<u64, Vg> = BTreeMap::new(); for j in 0..n { m.insert(j as u64, Vg(black_box(Default::default()))); } println!("{} {} {}", get_g(&m, n as u64), contains_g(&m, 3), remove_g(&mut m, 2)); }
    { let mut m: BTreeMap<i32, Vh> = BTreeMap::new(); for j in 0..n { m.insert(j as i32, Vh(black_box(Default::default()))); } println!("{} {} {}", get_h(&m, n as i32), contains_h(&m, 3), remove_h(&mut m, 2)); }
    { let mut m: BTreeMap<u64, Vi> = BTreeMap::new(); for j in 0..n { m.insert(j as u64, Vi(black_box(Default::default()))); } println!("{} {} {}", get_i(&m, n as u64), contains_i(&m, 3), remove_i(&mut m, 2)); }
    { let mut m: BTreeMap<u32, Vj> = BTreeMap::new(); for j in 0..n { m.insert(j as u32, Vj(black_box(Default::default()))); } println!("{} {} {}", get_j(&m, n as u32), contains_j(&m, 3), remove_j(&mut m, 2)); }
}

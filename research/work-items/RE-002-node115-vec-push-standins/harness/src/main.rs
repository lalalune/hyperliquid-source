use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use vpdep::{S376, S296};
#[inline(never)] pub fn p1(v: &mut Vec<S376>, x: S376) { v.push(x) }
#[inline(never)] pub fn p2(v: &mut Vec<S376>, x: S376) { v.push(x) }
#[inline(never)] pub fn p3(v: &mut Vec<S376>, x: S376) { v.push(x) }
#[inline(never)] pub fn q1(v: &mut Vec<S296>, x: S296) { v.push(x) }
#[inline(never)] pub fn q2(v: &mut Vec<S296>, x: S296) { v.push(x) }
#[inline(never)] pub fn q3(v: &mut Vec<S296>, x: S296) { v.push(x) }
fn main() {
    let mut v = Vec::new(); let mut w = Vec::new();
    p1(&mut v, black_box(S376 { d: vpdep::D(1), v: Vec::new(), s: String::new(), b: None, e: vpdep::D(0), a: [1; 37] })); p2(&mut v, black_box(S376 { d: vpdep::D(2), v: Vec::new(), s: String::new(), b: None, e: vpdep::D(0), a: [2; 37] })); p3(&mut v, black_box(S376 { d: vpdep::D(3), v: Vec::new(), s: String::new(), b: None, e: vpdep::D(0), a: [3; 37] }));
    q1(&mut w, black_box(S296 { d: vpdep::D(1), v: Vec::new(), s: String::new(), b: None, e: vpdep::D(0), a: [1; 27] })); q2(&mut w, black_box(S296 { d: vpdep::D(2), v: Vec::new(), s: String::new(), b: None, e: vpdep::D(0), a: [2; 27] })); q3(&mut w, black_box(S296 { d: vpdep::D(3), v: Vec::new(), s: String::new(), b: None, e: vpdep::D(0), a: [3; 27] }));
    vpdep::up376(&mut v, black_box(S376 { d: vpdep::D(4), v: Vec::new(), s: String::new(), b: None, e: vpdep::D(0), a: [4; 37] })); vpdep::up296(&mut w, black_box(S296 { d: vpdep::D(4), v: Vec::new(), s: String::new(), b: None, e: vpdep::D(0), a: [4; 27] }));
    black_box((&v, &w));
}

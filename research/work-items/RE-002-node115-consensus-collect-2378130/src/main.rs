#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct In { pub user: [u8; 20], pub x: u32, pub y: [u64; 2] }

pub struct Out { pub tag: u64, pub k: u8, pub user: [u8; 20], pub name: String, pub d: D, pub rest: [u64; 35] }
pub struct D(pub Vec<u64>);
impl Drop for D { #[inline(never)] fn drop(&mut self) { if self.0.len() == 3 { println!("drop {:?}", self.0); } } }

#[inline(never)]
pub fn mk(v: &[In], a: &u8, b: &[u8; 12], c: &u64) -> Vec<Out> {
    v.iter().map(|p| {
        let mut rest = [0u64; 35];
        for i in 0..35 { rest[i] = black_box(*c ^ i as u64 ^ p.y[i % 2]); }
        let name = format!("{:?}{}", b, p.x); let n2 = format!("{:?}{:?}{}", p.user, b, c); let n3 = format!("{:x}{:?}", p.y[0], p.y); let name = name + &n2 + &n3; if name.len() == 7 { panic!("bad {}", name); }
        Out { tag: 0xc2, k: *a, user: p.user, name, d: D(vec![1]), rest }
    }).collect()
}

fn main() {
    let n = std::env::args().count();
    let v: Vec<In> = (0..n).map(|i| In { user: [i as u8; 20], x: i as u32, y: [1, 2] }).collect();
    let o = mk(&v, &black_box(3), &black_box([1; 12]), &black_box(9));
    println!("{} {}", o.len(), o.iter().map(|x| x.name.len() as u64 + x.rest[3] + x.tag).sum::<u64>());
}

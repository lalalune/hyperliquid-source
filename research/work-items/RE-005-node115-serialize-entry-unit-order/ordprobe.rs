// Transient probe (MIT): emission order of local and upstream items in one rustc 1.95.0 codegen unit.
use std::hint::black_box;

#[inline(never)]
pub fn zz_first_in_source(v: &mut Vec<u64>, x: u64) {
    v.push(x.wrapping_mul(3));
}

#[inline(never)]
pub fn mm_second_in_source(v: &[u64]) -> u64 {
    v.iter().fold(0u64, |a, b| a ^ b.rotate_left(7))
}

#[inline(never)]
pub fn aa_third_in_source(v: &mut Vec<u32>, x: u32) {
    v.extend_from_slice(&[x, x ^ 1, x ^ 2]);
}

pub struct Zed(u64);
impl Zed {
    #[inline(never)]
    pub fn bump(&mut self) -> u64 { self.0 = self.0.wrapping_add(black_box(5)); self.0 }
}

fn main() {
    let mut a = Vec::new();
    zz_first_in_source(&mut a, black_box(4));
    let mut b = Vec::new();
    aa_third_in_source(&mut b, black_box(9));
    let mut z = Zed(black_box(1));
    println!("{} {} {} {}", mm_second_in_source(&a), b.len(), z.bump(), a.len());
}

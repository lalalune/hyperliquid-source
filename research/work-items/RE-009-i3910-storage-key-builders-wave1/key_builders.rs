//! Clean-room zero-dependency rustc 1.95.0 reconstruction for 6 node #115 storage FDEs (+1,127 B):
//! - 0x57c4870 (121 B): prefix_h256_empty
//! - 0x57c48f0 (244 B): prefix_u64_be
//! - 0x2480b30 & 0x24832e0 (2 x 194 B): core::ptr::drop_in_place<btree_map::IntoIter<String, Val72>>
//! - 0x22f9a90 & 0x22fa360 (2 x 187 B): core::ptr::drop_in_place<TrioOrPair>

#[cfg(not(test))]
extern crate jem_shim;

#[cfg(not(test))]
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

use std::any::Any;
use std::collections::BTreeMap;
use std::hint::black_box;

pub struct PrefixBox {
    pub prefix: Vec<u8>,
}

#[inline(never)]
pub fn prefix_empty_a(p: &PrefixBox) -> Vec<u8> {
    let mut a = Vec::with_capacity(p.prefix.len());
    a.extend_from_slice(&p.prefix);
    [a, Vec::new()].as_slice().concat()
}

#[inline(never)]
pub fn prefix_h256_a(p: &PrefixBox, key: &[u8; 32]) -> Vec<u8> {
    let mut a = Vec::with_capacity(p.prefix.len());
    a.extend_from_slice(&p.prefix);
    [a, key.to_vec()].as_slice().concat()
}

#[inline(never)]
pub fn prefix_h256_empty(p: &PrefixBox, key: &[u8; 32]) -> Vec<u8> {
    let parts: &[Vec<u8>] = &[prefix_h256_a(p, key), Vec::new()];
    parts.concat()
}

#[inline(never)]
pub fn prefix_u64_be(p: &PrefixBox, n: u64) -> Vec<u8> {
    let parts: &[Vec<u8>] = &[prefix_empty_a(p), n.to_be_bytes().to_vec()];
    parts.concat()
}

#[inline(never)]
pub fn force_concat_dynamic(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

pub struct Val72 {
    pub a: [u64; 9],
}

impl Drop for Val72 {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self as *mut Val72);
        if black_box(self.a[0] == 0xdead) {
            panic!("val72");
        }
    }
}

pub struct ComplexItem(pub String, pub Vec<u8>);

impl Drop for ComplexItem {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self as *mut ComplexItem);
        if black_box(self.1.len() == 0xdead) {
            panic!("complex");
        }
    }
}

pub enum TrioOrPair {
    Three([Vec<ComplexItem>; 2], Vec<ComplexItem>),
    Two([Vec<ComplexItem>; 2]),
}

#[cfg(not(test))]
fn main() {
    let f0: fn(&[Vec<u8>]) -> Vec<u8> = black_box(force_concat_dynamic);
    let f1a: fn(&PrefixBox) -> Vec<u8> = black_box(prefix_empty_a);
    let f2a: fn(&PrefixBox, &[u8; 32]) -> Vec<u8> = black_box(prefix_h256_a);
    let f3: fn(&PrefixBox, &[u8; 32]) -> Vec<u8> = black_box(prefix_h256_empty);
    let f4: fn(&PrefixBox, u64) -> Vec<u8> = black_box(prefix_u64_be);

    let p = black_box(PrefixBox { prefix: vec![b'E', b'a'] });
    let k = black_box([7u8; 32]);
    black_box(f0(&[p.prefix.clone(), p.prefix.clone(), p.prefix.clone()]));
    black_box(f1a(&p));
    black_box(f2a(&p, &k));
    black_box(f3(&p, &k));
    black_box(f4(&p, black_box(42)));

    let mut m1: BTreeMap<String, Val72> = BTreeMap::new();
    m1.insert("k".to_string(), Val72 { a: [0; 9] });
    let b1: Box<dyn Any> = Box::new(m1.into_iter());
    black_box(b1);

    let t1: Box<dyn Any> = Box::new(TrioOrPair::Three([Vec::new(), Vec::new()], Vec::new()));
    let t2: Box<dyn Any> = Box::new(TrioOrPair::Two([Vec::new(), Vec::new()]));
    black_box((t1, t2));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_builders_and_drops_behave_expectedly() {
        let p = PrefixBox { prefix: vec![b'E', b'a'] };
        let k = [0xABu8; 32];
        let out_h = prefix_h256_empty(&p, &k);
        assert_eq!(&out_h[..2], b"Ea");
        assert_eq!(&out_h[2..], &k);

        let out_u = prefix_u64_be(&p, 0x0102_0304_0506_0708);
        assert_eq!(out_u, vec![b'E', b'a', 1, 2, 3, 4, 5, 6, 7, 8]);

        let mut m = BTreeMap::new();
        m.insert("a".to_string(), Val72 { a: [1; 9] });
        drop(m.into_iter());

        let t3 = TrioOrPair::Three(
            [vec![ComplexItem("x".into(), vec![1])], vec![]],
            vec![ComplexItem("y".into(), vec![2])],
        );
        let t2 = TrioOrPair::Two([vec![], vec![]]);
        drop((t3, t2));
    }
}

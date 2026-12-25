use std::collections::{BTreeMap, VecDeque};
#[derive(Clone)]
pub enum MapOrDeque<K, V> { Deque(VecDeque<(K, V)>), Map(BTreeMap<K, V>) }
#[derive(Clone)]
pub struct L1Map<K, V>(pub MapOrDeque<K, V>);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
#[derive(Clone, Copy)]
pub struct Row(pub [u64; 4]);
#[derive(Clone)]
pub struct Lend { pub extra: [u64; 3], pub pos: L1Map<u64, Row> }
pub struct Users(pub Vec<Lend>);
impl Users {
    #[inline(never)]
    pub fn get(&self, u: Address) -> &Lend { let u = std::hint::black_box(u); &self.0[u.0[0] as usize] }
}
#[derive(Clone, Copy)]
pub struct Sums(pub [u64; 6]);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error { E0, E1, E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E16 }
#[inline(never)]
pub fn health(s: Sums, u: &Address) -> i64 { let s = std::hint::black_box(s); s.0[0] as i64 + std::hint::black_box(u).0[1] as i64 }
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

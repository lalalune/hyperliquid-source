use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[derive(Clone, Copy)]
pub struct Address([u8; 20]);
#[derive(Clone)]
pub struct Asset(u32);
#[derive(Clone)]
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
type Assets = BTreeSet<Asset>;
type Liquidations = L1Map<Address, Assets>;
#[derive(Clone)]
pub enum Request {
    Cross(Option<Liquidations>),
    Isolated(Asset),
}
#[derive(Clone)]
pub struct Liquidate {
    user: Address,
    default: Address,
    request: Request,
}
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    use std::hint::black_box;
    black_box(Liquidate::clone as fn(&_) -> _);
}

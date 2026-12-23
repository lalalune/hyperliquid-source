#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Stand-in probe (MIT) for the #115 B-tree insert at 0x1497040: a map from a one-byte 13-variant enum
// key to a boxed trait object. The real key and trait are unknown; see README.
use std::collections::BTreeMap;
use std::fmt::Debug;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum CrateName { Base, PeriBase, Infra, Live, Nexus, Trade, Nn, L1, Node, Peripheral, NetUtils, Db, EvmRpc }

fn main() {
    let mut m: BTreeMap<CrateName, Box<dyn Debug>> = BTreeMap::new();
    let args: Vec<String> = std::env::args().collect();
    for a in args.into_iter() { m.insert(std::hint::black_box(CrateName::Base), Box::new(a)); }
    for i in 0..3u8 { m.insert(std::hint::black_box(CrateName::Infra), Box::new(i)); }
    std::hint::black_box(&m);
}

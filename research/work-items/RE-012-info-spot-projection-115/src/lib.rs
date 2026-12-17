//! MIT. Compile-only model of the spotDeployState row projection.
mod allocator {
    #[global_allocator]
    static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

#[repr(C)]
pub struct Row(Option<f64>, Fields, usize, f64, f64);
#[repr(C)]
pub struct First(String, u8, u8);
pub struct Fields(
    pub First,
    pub Option<String>,
    pub Vec<usize>,
    pub String,
    pub Vec<(Address, f64)>,
    pub Vec<(usize, f64)>,
    pub Vec<Address>,
);
#[repr(C, align(8))]
pub struct TokenState(
    [u8; 72],
    u8,
    u8,
    [u8; 6],
    Vec<usize>,
    Option<String>,
    [u8; 152],
    u64,
    [u8; 34],
    Option<[u8; 20]>,
);
#[repr(C)]
pub struct Meta([u64; 3], Vec<TokenState>);
#[repr(C)]
pub struct Context<'a>(&'a Meta, &'a State, &'a Index);

type Map<'a, 'b> = (&'a mut Context<'b>, &'a mut ());

use std::collections::{BTreeMap, BTreeSet, VecDeque};
type Value = [u64; 4];
#[repr(C)]
pub struct State([u8; 0x80], Inner);
#[repr(C)]
pub struct Inner([u8; 0x4f0], Index<Allocation>, Index<u64>);
type Address = [u8; 20];
const SPECIAL: Address = [0xff; 20];
#[repr(C)]
pub struct Allocation(Index<u64, Address>, Index<u64>, BTreeSet<Address>);

const UNITS: [f64; 256] = {
    let mut units = [1.; 256];
    let mut i = 1;
    while i < units.len() {
        units[i] = units[i - 1] * 10.;
        i += 1;
    }
    units
};

pub enum Index<Value = [u64; 4], K = usize> {
    Ring(VecDeque<(K, Value)>),
    Tree(BTreeMap<K, Value>),
}
impl<V, K: Ord> Index<V, K> {
    #[inline]
    fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Ring(items) => items
                .binary_search_by(|p| p.0.cmp(key))
                .ok()
                .and_then(|i| items.get(i))
                .map(|p| &p.1),
            Self::Tree(items) => items.get(key),
        }
    }
    fn entries(&self) -> Entries<'_, K, V> {
        match self {
            Self::Ring(items) => Entries::Ring(items.iter()),
            Self::Tree(items) => Entries::Tree(items.iter()),
        }
    }
}
#[inline(never)]
fn tree_next<'a, K, V>(
    it: &mut std::collections::btree_map::Iter<'a, K, V>,
) -> Option<(&'a K, &'a V)> {
    it.next()
}
enum Entries<'a, K, V> {
    Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
    Tree(std::collections::btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Entries<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(it) => it.next().map(|(k, v)| (k, v)),
            Self::Tree(it) => tree_next(it),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Ring(it) => it.size_hint(),
            Self::Tree(it) => it.size_hint(),
        }
    }
}
// Independently resolved GOT edges. Implementations remain outside this probe.
extern "Rust" {
    fn amount(state: &Inner, idx: usize) -> Option<u64>;
    fn label(idx: usize, meta: &Meta) -> String;
}
#[inline]
fn scale(n: u64, idx: usize, meta: &Meta) -> f64 {
    n as f64 / UNITS[meta.1.get(idx).unwrap().2 as usize]
}
#[no_mangle]
pub fn produce(ctx: &mut Map, idx: usize) -> Option<Row> {
    let meta = ctx.0 .0;
    let token = meta.1.get(idx).unwrap();
    let state = &ctx.0 .1 .1;
    let (special, by_address, by_index, addresses) = if let Some(a) = state.1.get(&idx) {
        (
            a.0.get(&SPECIAL).copied().unwrap_or(0) as f64,
            a.0.entries()
                .map(|(&k, &n)| (k, scale(n, idx, meta)))
                .collect(),
            a.1.entries()
                .map(|(&k, &n)| (k, scale(n, idx, meta)))
                .collect(),
            a.2.iter().copied().collect(),
        )
    } else {
        Default::default()
    };
    let amount = unsafe { amount(state, idx) };
    let keys = token.4.as_slice().to_vec();
    for key in keys.iter().copied() {
        let exists = match ctx.0 .2 {
            Index::Ring(r) => r.binary_search_by(|pair| pair.0.cmp(&key)).is_ok(),
            Index::Tree(t) => t.contains_key(&key),
        };
        if exists {
            return None;
        }
    }
    let first = First(unsafe { label(idx, meta) }, token.1, token.2);
    let extra = token.5.clone();
    let fixed = token.7 as f64 / 100000.;
    let quantity = state.2.get(&idx).map(|&n| scale(n, idx, meta));
    let other = special / UNITS[meta.1.get(idx).unwrap().2 as usize];
    let text = amount.unwrap_or_default().to_string();
    Some(Row(
        quantity,
        Fields(first, extra, keys, text, by_address, by_index, addresses),
        idx,
        fixed,
        other,
    ))
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<TokenState>() == 344 && offset_of!(TokenState, 9) == 322);
    assert!(offset_of!(TokenState, 4) == 80 && offset_of!(Context, 2) == 16);
    assert!(size_of::<(usize, Value)>() == 40 && size_of::<Index>() == 32);
    assert!(offset_of!(TokenState, 2) == 73 && offset_of!(Inner, 2) == 0x510);
    assert!(offset_of!(Meta, 1) == 24);
    assert!(size_of::<Row>() == 216 && size_of::<Option<Row>>() == 216);
    assert!(offset_of!(Row, 1) == 16);
    assert!(offset_of!(Fields, 1) == 152 && offset_of!(Fields, 2) == 32);
    assert!(offset_of!(TokenState, 7) == 280 && offset_of!(Row, 4) == 208);
    assert!(offset_of!(Fields, 3) == 56 && offset_of!(Fields, 4) == 80);
    assert!(offset_of!(Fields, 5) == 104 && offset_of!(Fields, 6) == 128);
    assert!(offset_of!(TokenState, 5) == 104 && offset_of!(State, 1) == 128);
    assert!(offset_of!(Inner, 1) == 0x4f0 && offset_of!(Row, 2) == 192);
    assert!(offset_of!(Allocation, 1) == 32 && offset_of!(Allocation, 2) == 64);
    assert!(size_of::<(Address, u64)>() == 32 && size_of::<(usize, u64)>() == 16);
    assert!(size_of::<Entries<Address, u64>>() == 72);
    assert!(size_of::<Allocation>() == 88 && size_of::<(usize, Allocation)>() == 96);
};

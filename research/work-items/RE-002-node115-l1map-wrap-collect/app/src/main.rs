use std::hint::black_box;
use ext::L1Map;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[repr(C)]
pub struct Val {
    pub a: Option<u64>,
    pub b: [u64; 4],
    pub c: Vec<u64>,
    pub d: [u64; 2],
    pub e: Option<Vec<[u64; 4]>>,
    pub f: [u64; 11],
}

#[repr(u64)]
pub enum Wrap {
    A([u64; 26]) = 0,
    B([u64; 26]) = 1,
    C(Val) = 2,
}

#[inline(never)]
pub fn wrap_all(m: L1Map<u64, Val>) -> L1Map<u64, Wrap> {
    m.into_iter().map(|(k, v)| (k, Wrap::C(v))).collect()
}

fn main() {
    let m: L1Map<u64, Val> = black_box(L1Map::Small(Default::default()));
    black_box(wrap_all(m));
    assert_eq!(std::mem::size_of::<(u64, Wrap)>(), 0xe0);
    assert_eq!(std::mem::offset_of!((u64, Wrap), 0), 0);
    assert_eq!(std::mem::size_of::<ext::IntoIter<u64, Val>>(), 72);
}

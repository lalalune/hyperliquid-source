use std::collections::BTreeMap;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone)]
pub struct S {
    pub a: String,
    pub b: String,
    pub c: Option<String>,
    pub x: Vec<String>,
    pub t: [u32; 3],
}

#[inline(never)]
pub fn dup(m: &BTreeMap<u64, S>) -> BTreeMap<u64, S> {
    m.clone()
}

fn main() {
    let mut m: BTreeMap<u64, S> = BTreeMap::new();
    let n = std::env::args().count() as u64;
    for i in 0..n * 20 {
        m.insert(i, S { a: "a".into(), b: String::new(), c: None, x: vec![], t: Default::default() });
    }
    let c = dup(&m);
    println!("{}", c.len() + std::mem::size_of::<S>());
}

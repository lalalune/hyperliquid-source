use rayon::prelude::*;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Address = [u8; 20];
#[repr(C)]
pub struct Detail([u64; 4], Vec<u8>, [u64; 11]);
#[repr(C)]
pub struct Data(Vec<Detail>, [u64; 11]);
#[repr(C)]
pub struct Row(Address, Data);
const _: () = assert!(size_of::<Row>() == 136 && size_of::<Detail>() == 144);
#[repr(C)]
pub struct Value([u64; 15]);
#[repr(C)]
pub struct State {
    project: fn(&Address, &State, Param, Option<&Value>) -> Option<Data>,
}
use std::mem::MaybeUninit;
#[repr(C, align(8))]
pub struct Param {
    kind: MaybeUninit<u32>,
    data: [u32; 3],
}
impl Param {
    fn owned(mut self) -> Self {
        self.kind.write(1);
        self
    }
}

#[inline(never)]
fn row(key: &Address, state: &State, p: Param, v: Option<&Value>) -> Option<Data> {
    (state.project)(key, state, p, v)
}
#[repr(C)]
pub struct Entry(Value, u64, Address);
#[unsafe(no_mangle)]
pub fn filter(v: &[Entry], pair: &(&[u32; 3], &State)) -> Vec<Row> {
    v.par_iter()
        .map(|e| (&e.2, &e.0))
        .filter_map(move |(a, val)| {
            let key = *a;
            let p = Param {
                kind: MaybeUninit::uninit(),
                data: *pair.0,
            };
            let d = row(&key, pair.1, p.owned(), Some(val))?;
            Some(Row(*a, d))
        })
        .collect()
}

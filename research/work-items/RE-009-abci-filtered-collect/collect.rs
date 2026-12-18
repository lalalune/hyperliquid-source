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
#[unsafe(no_mangle)]
pub fn filter(v: &indexmap::IndexMap<Address, Value>, pair: &(&[u32; 3], &State)) -> Vec<Row> {
    let it = v.par_iter().filter_map(move |(a, val)| {
        let (ctx, st) = *pair;
        let key = *a;
        let p = Param {
            kind: MaybeUninit::uninit(),
            data: *ctx,
        };
        let d = row(&key, st, p.owned(), Some(val))?;
        Some(Row(*a, d))
    });
    use_collector(it, Vec::from_par_iter)
}
#[inline(never)]
fn use_collector<I>(it: I, f: fn(I) -> Vec<Row>) -> Vec<Row> {
    f(it)
}
type List = std::collections::LinkedList<Vec<Row>>;
#[unsafe(no_mangle)]
pub fn add_row(v: &mut Vec<Row>, x: Row) {
    v.push(x)
}
#[unsafe(no_mangle)]
pub fn list(v: Vec<Row>, keep: fn(&Row) -> bool) -> List {
    v.into_par_iter().filter(keep).collect_vec_list()
}

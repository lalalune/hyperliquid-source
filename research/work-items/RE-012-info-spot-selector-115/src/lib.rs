//! MIT. Compile-only model of the spotDeployState selection and collection edge.
mod allocator {
    #[global_allocator]
    static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

#[repr(C)]
pub struct Row(Option<f64>, Fields, [u64; 3]);
#[repr(C)]
pub struct First(String, u64);
pub struct Fields(
    pub First,
    pub Option<String>,
    pub Vec<u64>,
    pub String,
    pub Vec<[u64; 4]>,
    pub Vec<[u64; 2]>,
    pub Vec<[u8; 20]>,
);
#[repr(C, align(8))]
pub struct TokenState(
    [u8; 73],
    u8,
    [u8; 6],
    Vec<usize>,
    [u8; 218],
    Option<[u8; 20]>,
);
#[repr(C)]
pub struct Meta([u64; 3], Vec<TokenState>);
#[repr(C)]
pub struct Context<'a>(&'a Meta, &'a State, &'a Index);

type Map<'a, 'b> = (&'a mut Context<'b>, &'a mut ());

use std::collections::{BTreeMap, VecDeque};
type Value = [u64; 4];
#[repr(C)]
pub struct State([u8; 0x590], Index<u64>);

#[no_mangle]
pub static UNITS: [f64; 256] = {
    let mut units = [1.; 256];
    let mut i = 1;
    while i < units.len() {
        units[i] = units[i - 1] * 10.;
        i += 1;
    }
    units
};

pub enum Index<Value = [u64; 4]> {
    Ring(VecDeque<(usize, Value)>),
    Tree(BTreeMap<usize, Value>),
}
extern "Rust" {
    // The remaining projection is outside this compile-only model.
    fn finish_row(context: &Context, idx: usize, keys: Vec<usize>) -> Row;
}
#[inline(never)]
fn produce(ctx: &mut Map, idx: usize) -> Option<Row> {
    let token = ctx.0 .0 .1.get(idx).unwrap();
    let keys = token.3.as_slice().to_vec();
    for key in keys.iter().copied() {
        let exists = match ctx.0 .2 {
            Index::Ring(r) => r.binary_search_by(|pair| pair.0.cmp(&key)).is_ok(),
            Index::Tree(t) => t.contains_key(&key),
        };
        if exists {
            return None;
        }
    }
    let quantity = match &ctx.0 .1 .1 {
        Index::Ring(items) => items
            .binary_search_by(|p| p.0.cmp(&idx))
            .ok()
            .and_then(|i| items.get(i))
            .map(|pair| pair.1),
        Index::Tree(items) => items.get(&idx).copied(),
    };
    let scaled = quantity.map(|n| n as f64 / UNITS[token.1 as usize]);
    let mut row = unsafe { finish_row(ctx.0, idx, keys) };
    row.0 = scaled;
    Some(row)
}
#[repr(C)]
pub struct Select<'a> {
    filter: (&'a Meta, [u8; 20]),
    range: std::ops::Range<usize>,
    tail: (),
    ctx: Context<'a>,
}
impl Iterator for Select<'_> {
    type Item = Row;
    #[inline]
    fn next(&mut self) -> Option<Row> {
        let filter = &mut self.filter;
        let mut map = (&mut self.ctx, &mut self.tail);
        self.range
            .try_fold((), move |(), idx| {
                if check(filter, idx) {
                    match produce(&mut map, idx) {
                        Some(t) => std::ops::ControlFlow::Break(t),
                        None => std::ops::ControlFlow::Continue(()),
                    }
                } else {
                    std::ops::ControlFlow::Continue(())
                }
            })
            .break_value()
    }
}
#[no_mangle]
pub fn query(iter: Select) -> Vec<Row> {
    iter.collect()
}

#[inline]
fn check(filter: &mut (&Meta, [u8; 20]), idx: usize) -> bool {
    filter.0 .1.get(idx).unwrap().5 == Some(filter.1)
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Select>() == 72 && offset_of!(Select, range) == 32);
    assert!(offset_of!(Select, ctx) == 48 && offset_of!(Select, tail) == 48);
    assert!(size_of::<TokenState>() == 344 && offset_of!(TokenState, 5) == 322);
    assert!(offset_of!(TokenState, 3) == 80 && offset_of!(Context, 2) == 16);
    assert!(size_of::<(usize, Value)>() == 40 && size_of::<Index>() == 32);
    assert!(offset_of!(TokenState, 1) == 73 && offset_of!(State, 1) == 0x590);
    assert!(offset_of!(Meta, 1) == 24);
    assert!(size_of::<Row>() == 216 && size_of::<Option<Row>>() == 216);
    assert!(offset_of!(Row, 1) == 16);
};

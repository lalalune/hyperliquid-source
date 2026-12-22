#![allow(dead_code)]
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(u64)]
pub enum Kind {
    A,
    B,
}
type Buffer = Option<Vec<[u64; 4]>>;
#[repr(u64)]
pub enum Sub {
    A([u64; 4], Buffer, [u64; 9]),
    B([u64; 4], Buffer, [u64; 9]),
}
#[repr(C)]
pub struct Rec {
    kind: Kind,
    start: [u64; 6],
    fields: Fields,
    end: [u64; 10],
}
pub struct Fields {
    first: Buffer,
    extra: Option<Sub>,
}
#[repr(C)]
pub struct Both {
    pair: [Rec; 2],
    price: u64,
    index: u64,
    size: u64,
    product: u64,
    zero: u64,
    id: [u32; 3],
    flag: bool,
}
#[repr(C)]
pub struct Input {
    pair: [Rec; 2],
    index: u64,
    price: u64,
    size: u64,
    product: u64,
    zero: u64,
    id: [u32; 3],
    flag: bool,
}

#[repr(C)]
pub struct Meta {
    #[cfg(test)]
    script: std::cell::RefCell<Vec<u64>>,
    #[cfg(not(test))]
    opaque: [usize; 4],
}
#[derive(Debug)]
#[repr(u8)]
pub enum Error {
    Code0,
    Code1,
    Code2,
    Code3,
    Code4,
    Code5,
    Code6,
    Code7,
    Code8,
    ZeroPrice,
    Code10,
    Code11,
    Code12,
    Code13,
    Code14,
    Code15,
    Code16,
    Product,
    Code18,
    Code19,
    Code20,
    Code21,
    Code22,
    Missing,
    Code24,
    Code25,
    Code26,
    Code27,
    Code28,
    Code29,
    Code30,
    Code31,
    Code32,
    Code33,
    Code34,
    Code35,
    Code36,
}
#[cfg(test)]
mod controls;
#[cfg(test)]
use controls::route;
#[cfg(not(test))]
extern "Rust" {
    fn route(m: &Meta, input: Input, balance: Option<&mut [u64; 2]>)
        -> Result<Option<Both>, Error>;
}
#[no_mangle]
pub fn collect_rows(
    items: Vec<Both>,
    m: &Meta,
    mut balance: Option<&mut [u64; 2]>,
) -> Result<Vec<Both>, Error> {
    items
        .into_iter()
        .map(move |r| {
            let Both {
                pair,
                price,
                index,
                size,
                product,
                zero,
                id,
                flag,
            } = r;
            let input = Input {
                pair,
                price,
                index,
                size,
                product,
                zero,
                id,
                flag,
            };
            // Only the test double is executed. The object probe leaves the Rust call unlinked.
            unsafe { route(m, input, balance.as_deref_mut()) }?.ok_or(Error::Missing)
        })
        .collect()
}

// Auxiliary instantiation for CGU partitioning only. Never called by collect_rows.
#[cfg(not(any(test, standalone)))]
#[no_mangle]
pub fn unique_indices(v: &mut Vec<Both>) {
    v.sort_by_key(|r| r.index);
    v.dedup_by_key(|r| r.index);
}

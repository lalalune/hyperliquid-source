#![allow(dead_code)]
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(u64)]
pub enum Kind {
    A,
    B,
}
#[repr(C)]
// The missing capacity sentinel leaves the other two slots unused.
// All constructed present buffers own the raw parts of a Vec<[u64;4]>.
pub struct Buffer {
    capacity: usize,
    ptr: *mut [u64; 4],
    len: usize,
}
impl Drop for Buffer {
    #[inline(always)]
    fn drop(&mut self) {
        if self.capacity != 1 << 63 {
            // SAFETY: only present buffers own a vector, released once here.
            unsafe { drop(Vec::from_raw_parts(self.ptr, self.len, self.capacity)) }
        }
    }
}

#[repr(u32)]
pub enum Side {
    A,
    B,
}
#[repr(C)]
pub struct Sub(Side, [u64; 4], Buffer, [u64; 9]);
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
    size: [u64; 1],
    product: u64,
    zero: u64,
    id: [u32; 3],
    flag: bool,
}

use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::num::NonZeroU64;
#[repr(C, align(16))]
pub struct Outcome([u64; 18]);
#[repr(C)]
pub struct Meta {
    spots: Vec<[usize; 4]>,
    gap: [usize; 6],
    classes: Classes,
    extra: [u8; 0x200 - 0x48 - size_of::<Classes>()],
    denied: BTreeSet<usize>,
}
#[repr(C)]
struct Classes {
    a: IndexMap<usize, usize>,
    skip: [u8; 0x90 - size_of::<IndexMap<usize, usize>>()],
    b: IndexMap<usize, Outcome>,
}
#[repr(C)]
struct Context<'a>(
    &'a bool,
    &'a mut [u64; 2],
    &'a bool,
    &'a Meta,
    &'a usize,
    &'a u64,
    &'a NonZeroU64,
    &'a usize,
);
#[cfg(not(test))]
extern "Rust" {
    fn opposite(
        c: &Classes,
        i: usize,
        price: NonZeroU64,
        m: &Meta,
    ) -> Result<(usize, NonZeroU64), u8>;
    fn adjust(input: [Rec; 2], c: &mut Context) -> [Result<Rec, u8>; 2];

}
#[no_mangle]
pub fn route(m: &Meta, input: Input, balance: Option<&mut [u64; 2]>) -> Result<Option<Both>, u8> {
    let index = input.index;
    let flag = input.flag;
    let raw_price = input.price;
    let price = NonZeroU64::new(raw_price).ok_or(9u8)?;
    let size = input.size;
    let spot = m.spot(index as usize);
    {
        let key = spot[0];
        if m.denied.contains(&key) || m.classes.lookup(&key).is_none() {
            return Ok(None);
        }
    }
    let other = spot[1];
    // The paired quote helper returns the opposite spot and a nonzero price.
    let (i, value) = unsafe { opposite(&m.classes, index as usize, price, m) }?;
    let token = m.spot(i)[0];
    let quantity = size[0];
    let flipped = !flag;

    let id = &input.id;
    let mut rows = std::mem::ManuallyDrop::new(input.pair);
    let pair = if let Some(balance) = balance {
        let mut cx = Context(
            &flag, balance, &flipped, m, &token, &quantity, &value, &other,
        );
        // SAFETY: the rows have just moved from input. convert consumes them
        // even if the downstream adjustment unwinds. Neither path uses them twice.
        combine(unsafe { convert(&mut rows, &mut cx) })?
    } else {
        std::mem::ManuallyDrop::into_inner(rows)
    };
    let [x, y] = pair;
    Ok(Some(
        checked(i as u64, id, flipped, value.get(), quantity, [y, x]).ok_or(17u8)?,
    ))
}
#[inline(never)]
fn combine(input: [Result<Rec, u8>; 2]) -> Result<[Rec; 2], u8> {
    let [a, b] = input;
    match (a, b) {
        (Ok(a), Ok(b)) => Ok([a, b]),
        (Err(e), _) | (_, Err(e)) => Err(e),
    }
}
#[inline(never)]
fn checked(b: u64, id: &[u32; 3], flag: bool, a: u64, c: u64, pair: [Rec; 2]) -> Option<Both> {
    let product = a.checked_mul(c)?;
    if product >= i64::MAX as u64 {
        return None;
    }
    Some(Both {
        pair,
        price: a,
        index: b,
        size: c,
        product,
        zero: 0,
        id: *id,
        flag,
    })
}
impl Classes {
    #[inline]
    fn lookup(&self, key: &usize) -> Option<&Outcome> {
        let id = *self.a.get(key)?;
        self.b.get(&{ id })
    }
}
#[inline(never)]
unsafe fn convert(
    input: &mut std::mem::ManuallyDrop<[Rec; 2]>,
    c: &mut Context,
) -> [Result<Rec, u8>; 2] {
    unsafe { adjust(std::mem::ManuallyDrop::take(input), c) }
}
impl Meta {
    #[inline]
    fn spot(&self, index: usize) -> &[usize; 4] {
        &self.spots[index]
    }
}
// Additional map uses for codegen partitioning. They are never called by route.
pub mod use_maps {
    use super::*;
    #[inline(never)]
    pub fn insert(
        a: &mut IndexMap<usize, usize>,
        b: &mut IndexMap<usize, Outcome>,
        i: usize,
        y: Outcome,
    ) {
        a.insert(i, i);
        b.insert(i, y);
        std::hint::black_box(a.get(&i));
        std::hint::black_box(b.get(&i));
    }
}

pub fn aux(m: &mut IndexMap<u32, usize>, k: u32) {
    m.insert(k, 1);
    std::hint::black_box(m.get(&k));
}

#[cfg(test)]
mod controls;
#[cfg(test)]
use controls::{adjust, opposite};

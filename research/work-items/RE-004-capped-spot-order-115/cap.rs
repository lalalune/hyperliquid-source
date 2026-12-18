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
    factor: u64,
    index: u64,
    capped: u64,
    product: u64,
    reserved: u64,
    stamp: [u32; 3],
    side: bool,
}
#[repr(C)]
pub struct Meta {
    pairs: Vec<[usize; 4]>,
    tokens: Vec<Token>,
}
#[repr(C)]
struct Token {
    prefix: [u64; 9],
    size_places: u8,
    wei_places: u8,
    tail: [u8; 270],
}
mod scale {
    use super::*;
    impl Token {
        fn factor(&self) -> Option<u64> {
            let digits = self.wei_places.checked_sub(self.size_places)?;
            10u64.checked_pow(digits.into())
        }
    }
    #[no_mangle]
    #[inline(never)]
    pub fn wei_to_size(wei: u64, token: usize, meta: &Meta) -> u64 {
        let row = meta.tokens.get(token).unwrap();
        wei / row.factor().unwrap()
    }
}

impl Meta {
    #[inline]
    fn base(&self, index: usize) -> usize {
        self.pairs[index][0]
    }
}
#[track_caller]
#[no_mangle]
pub fn order(
    index: usize,
    stamp: [u32; 3],
    side: bool,
    factor: std::num::NonZeroU64,
    wei: u64,
    pair: [Rec; 2],
    meta: &Meta,
) -> Option<Both> {
    let available = scale::wei_to_size(wei, meta.base(index), meta);
    let capped = (1_000_000_000_000_000_000 / factor).min(available);
    let product = factor.get().checked_mul(capped)?;
    if product >= i64::MAX as u64 {
        return None;
    }
    Some(Both {
        pair,
        factor: factor.get(),
        index: index as u64,
        capped,
        product,
        reserved: 0,
        stamp,
        side,
    })
}

#[cfg(test)]
mod controls;

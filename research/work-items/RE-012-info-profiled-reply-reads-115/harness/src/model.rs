//! Result extents and out-of-line reader models. Their bodies carry no claim.
use std::hint::black_box;

pub type Address = [u8; 20];

#[repr(C)]
pub struct State {
    pub opaque: [u64; 138],
    pub chain: Box<Chain>,
    pub tail: [u64; 3],
}

#[repr(C)]
pub struct Chain {
    pub opaque: [u64; 614],
    pub dexes: Vec<Dex>,
}

/// One 0x510-byte DEX row. Its contents are not modeled.
pub type Dex = [u64; 162];

/// Owned four-word reply. Its cleanup lives outside this crate.
pub struct Reply {
    pub parts: [sampler::Part; 2],
    pub rest: [u64; 2],
}

/// Owned three-word reply with the same cleanup boundary.
pub struct Rows {
    pub parts: [sampler::Part; 2],
    pub rest: u64,
}

/// Row iterator with the chain borrowed by its mapping closure.
pub struct DexRows<'a> {
    pub rows: std::slice::Iter<'a, Dex>,
    pub chain: &'a Chain,
}

/// Per-user staking row. Only the byte at +0x1c is read here.
#[repr(C)]
pub struct Delegator {
    pub opaque: [u32; 7],
    pub mode: u8,
}

#[inline(always)]
fn any<T>() -> T {
    black_box(None::<T>).unwrap()
}

macro_rules! reader {
    ($($name:ident -> $r:ty;)*) => {
        $(#[inline(never)]
        pub fn $name(mut chain: &Chain) -> $r {
            black_box(&mut chain);
            any()
        })*
    };
}
reader! {
    perp_annotations -> Reply;
    token_annotations -> Reply;
    perp_categories -> Reply;
    validator_votes -> Rows;
}

#[inline(never)]
pub fn collect_dexes(mut rows: DexRows<'_>) -> Rows {
    black_box(&mut rows);
    any()
}

#[inline(never)]
pub fn deleg_user(mut chain: &Chain, mut user: Address) -> &Delegator {
    black_box((&mut chain, &mut user));
    any()
}

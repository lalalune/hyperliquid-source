//! MIT. ABI projection for the mark fold. Link the two impact walks to the adjustment and its physical return.
#[path = "../../../src/node115-risk-mark-collect/px/src/pricing.rs"]
pub mod pricing;

use std::collections::BTreeSet;
use std::num::NonZeroU64;

pub struct Side {
    pub levels: Box<[funding::Level]>,
    pub orders: Box<[funding::Slot]>,
}

impl Side {
    pub fn view(&self) -> funding::Book<'_> {
        funding::Book {
            levels: &self.levels,
            orders: &self.orders,
        }
    }
}

#[repr(C)]
pub struct Book {
    // Owned logical views at the observed offsets. No live pool pointers.
    pub prefix: [u64; 21],
    pub first: Side,
    pub second: Side,
    pub tail: [u64; 7],
}

#[repr(C)]
pub struct OraclePx {
    pub px: u64,
    pub rest: [u64; 11],
}

pub struct Books(pub Vec<Book>);
pub struct Oracle(pub Vec<OraclePx>);

impl Oracle {
    pub fn px(&self, asset: u64) -> u64 {
        self.0[(asset % 10_000) as usize].px
    }
}

#[repr(C)]
pub struct Ctx {
    pub prefix: [u64; 41],
    pub target: u64,
    pub attenuated: BTreeSet<u64>,
    pub directional: bool,
}

// Logical inputs only. The fold forwards this pointer unchanged.
pub struct Params {
    pub group: u64,
    pub decimals: Vec<u8>,
}

// Only the first side supplies an Option niche. The second still comes
// from the checked NonZeroU64 in the existing adjustment model.
#[repr(C)]
pub struct Quote {
    pub fraction: f64,
    pub first: NonZeroU64,
    pub second: u64,
}

#[inline(never)]
pub fn quote(ctx: &Ctx, asset: u64, word: u64, book: &Book, p: &Params) -> Option<Quote> {
    pricing::Pricing {
        group: p.group,
        decimals: &p.decimals,
        directional: ctx.directional,
        attenuated: &ctx.attenuated,
    }
    .adjustment(asset, word, || {
        let a = funding::impact(book.first.view(), ctx.target).expect("first side");
        let b = funding::impact(book.second.view(), ctx.target).expect("second side");
        (a, b)
    })
    .map(|q| Quote {
        fraction: q.fraction,
        first: q.first,
        second: q.second.get(),
    })
}

#[derive(Debug)]
pub enum Mark {
    Computed(f64),
    Oracle(u64),
}

// Upstream instantiation of the shared RawVec growth specialization.
pub fn append(rows: &mut Vec<(u64, Mark)>, row: (u64, Mark)) {
    rows.push(row);
}

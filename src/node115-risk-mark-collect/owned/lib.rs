//! Node #115 owned asset collection (0x2a03d80, 0x29f9d30 and 0x24e5d00).
//! Book views and configuration are typed projections, not borrowed native memory.
#![forbid(unsafe_code)]

use node115_funding_premium::{premium, Book, Config, Market};
use rayon::prelude::*;
use std::{collections::BTreeSet, num::NonZeroU64};

#[cfg(feature = "comparison")]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// A pair of logical book walks at the offsets passed by 0x44d9060.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BookRow<'a> {
    prefix: [u64; 21],
    first: Book<'a>,
    second: Book<'a>,
    suffix: [u64; 7],
}

impl<'a> BookRow<'a> {
    pub fn new(first: Book<'a>, second: Book<'a>) -> Self {
        Self {
            prefix: [0; 21],
            first,
            second,
            suffix: [0; 7],
        }
    }
}

/// Word zero of each 96-byte oracle row is the raw reference for this fold.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OracleRow {
    pub reference: u64,
    pub rest: [u64; 11],
}

#[repr(u64)]
#[derive(Debug, PartialEq)]
pub enum Mark {
    Premium(f64) = 0,
    Oracle(u64) = 1,
}

#[repr(C)]
#[derive(Debug, PartialEq)]
pub struct Record {
    pub asset: u64,
    pub mark: Mark,
}

// 0x24e5e5f tests word one for zero before reading word zero.
#[repr(C)]
struct Adjustment {
    value: f64,
    first: NonZeroU64,
    second: NonZeroU64,
}

#[inline(never)]
fn price(
    config: &Config<'_>,
    asset: u64,
    oracle: u64,
    row: &BookRow<'_>,
    market: &Market<'_>,
) -> Option<Adjustment> {
    let value = premium(asset, oracle, *market, *config, row.first, row.second)
        .expect("invalid premium inputs")?;
    Some(Adjustment {
        value: value.value,
        first: NonZeroU64::new(value.first_impact)?,
        second: NonZeroU64::new(value.second_impact)?,
    })
}

/// Consume the original asset vector. The full asset selects skip membership
/// and notional overrides. Only the book and oracle row lookups use its residue.
///
/// # Panics
/// Unskipped missing rows and invalid market metadata panic. The typed book
/// walk also rejects cyclic links or a partial fill at zero price. Those two
/// malformed-input diagnostics are local guardrails, outside the native ABI.
#[allow(clippy::ptr_arg)] // The fold captures pointers to vector headers at +8 and +24.
pub fn collect_marks(
    ids: Vec<u64>,
    skip: &BTreeSet<u64>,
    books: &Vec<BookRow<'_>>,
    config: &Config<'_>,
    oracle: &Vec<OracleRow>,
    market: &Market<'_>,
) -> Vec<Record> {
    ids.into_par_iter()
        .filter_map(move |asset| {
            if skip.contains(&asset) {
                return None;
            }
            let i = (asset % 10_000) as usize;
            let book = &books[i];
            // Preserve the observed capture order: skip, books, pricing, oracle, market.
            let pricing = config;
            let reference = oracle[i].reference;
            Some(Record {
                asset,
                mark: match price(pricing, asset, reference, book, market) {
                    Some(quote) => Mark::Premium(quote.value),
                    None => Mark::Oracle(reference),
                },
            })
        })
        .collect()
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<BookRow>() == 0x120);
    assert!(offset_of!(BookRow, first) == 0xa8);
    assert!(offset_of!(BookRow, second) == 0xc8);
    assert!(size_of::<OracleRow>() == 0x60);
    assert!(size_of::<Option<Adjustment>>() == 24);
    assert!(offset_of!(Adjustment, first) == 8);
    assert!(size_of::<Record>() == 24);
    assert!(offset_of!(Record, mark) == 8);
};

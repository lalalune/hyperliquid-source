//! The view of a spot fill on the paired book, node 115 0x29ae560. All names are ours. MIT.
#![crate_type = "staticlib"]
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
use std::num::NonZeroU64;
use types::{opposite, route, Context, Paired, Row};

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
struct Jemalloc;
// SAFETY: jemalloc's own contract; every layout here has an alignment of at most 16.
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { _rjem_malloc(l.size()) }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { _rjem_sdallocx(p, l.size(), 0) }
}
#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

#[derive(Clone)]
pub struct Tag { pub kind: u8, pub hash: [u8; 32] }
/// 0x2b8 bytes: the row, an optional price +0x288, three flags +0x290..+0x292, a 33-byte value +0x293.
pub struct Fill { pub row: Row, pub price: Option<NonZeroU64>, pub f0: bool, pub f1: bool, pub side: bool, pub tag: Tag }

/// The router's result in the field order of a stored row.
#[inline]
fn stored(p: Paired) -> Row {
    Row { flag: p.flag, index: p.index, price: p.price, size: p.size, halves: p.halves, zero: p.zero, id: p.id }
}
impl Fill {
    /// The same fill as seen from the paired book, or nothing if that book cannot take it.
    #[inline(never)]
    pub fn on_paired_book(&self, balance: Option<&mut [u64; 2]>, cx: &Context) -> Option<Fill> {
        let Fill { row, price, f0, f1, side, tag } = self;
        let (side, f0, f1, index, price) = (*side, *f0, *f1, row.index as usize, *price);
        let meta = &cx.meta;
        let price = match price {
            Some(p) => Some(opposite(&cx.classes, index, p, meta).ok()?.1),
            None => None,
        };
        (|| {
            let paired = match route(meta, row.clone(), balance) {
                Err(_) | Ok(None) => return None,
                Ok(Some(p)) => p,
            };
            Some(Fill { row: stored(paired), price, f0, f1, side: !side, tag: tag.clone() })
        })()
    }
}

/// Second user of the row clone and of the row's drop, so that both stay out of line as in #115.
#[inline(never)]
fn copies(rows: &[Row]) -> Vec<Row> { rows.iter().map(|r| r.clone()).collect() }
#[no_mangle]
pub extern "C" fn seed() -> usize {
    let f: fn(&Fill, Option<&mut [u64; 2]>, &Context) -> Option<Fill> = Fill::on_paired_book;
    black_box(f as usize) ^ black_box(copies as fn(&[Row]) -> Vec<Row> as usize)
}

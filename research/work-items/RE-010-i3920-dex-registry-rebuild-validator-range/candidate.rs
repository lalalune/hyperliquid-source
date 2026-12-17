// SPDX-License-Identifier: MIT
// Independently authored from #115 0x22b3160 arithmetic and iterator ABI.
#[repr(C)]
pub struct Row { pub prefix: [u64; 10], pub pdi: u64 }
#[inline(never)]
fn collect<I: Iterator<Item=u64>>(input: I) -> Vec<u64> { input.collect() }
#[no_mangle]
pub fn validator_range(row: &Row, start: u64, end: u64) -> Vec<u64> {
    #[cfg(public_input)]
    { collect_native(Input { row, start, end }) }
    #[cfg(not(public_input))]
    { collect((start..end).map(|i| row.pdi * 10000 + i)) }
}
// Allocation projection: the original uses a size-only allocation entry and
// a (pointer, size, zero flags) release entry for this eight-byte-aligned Vec.
#[cfg(allocator_projection)]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn range_allocate(size: usize) -> *mut u8;
        fn range_release(ptr: *mut u8, size: usize, flags: i32);
    }
    pub struct Projection;
    unsafe impl GlobalAlloc for Projection {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 { range_allocate(l.size()) }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) { range_release(p, l.size(), 0) }
    }
}
#[cfg(allocator_projection)]
#[global_allocator]
static ALLOC: allocator::Projection = allocator::Projection;
fn main() { std::hint::black_box(validator_range as fn(&Row,u64,u64)->Vec<u64>); }

#[cfg(test)]
mod tests {
    use super::*;
    fn row(pdi: u64) -> Row { Row { prefix: [0; 10], pdi } }
    #[test]
    fn zero_and_reversed_do_not_multiply() {
        let r = row(u64::MAX);
        for (a,b) in [(0,0), (1,0), (u64::MAX,u64::MAX), (u64::MAX,0)] {
            assert!(validator_range(&r,a,b).is_empty());
        }
    }
    #[test]
    fn stored_pdi_and_nonzero_lower_bound() {
        assert_eq!(validator_range(&row(7),3,6), [70003,70004,70005]);
        assert_eq!(validator_range(&row(0),u64::MAX-2,u64::MAX), [u64::MAX-2,u64::MAX-1]);
        for p in [0,1,17,u64::MAX/10000] {
            for a in [0,1,6] {
                assert_eq!(validator_range(&row(p),a,a+3),
                    (a..a+3).map(|i| (u128::from(p)*10000+u128::from(i)) as u64).collect::<Vec<_>>());
            }
        }
    }
    #[test]
    fn exact_arithmetic_edges() {
        let p=u64::MAX/10000;
        let remainder=u64::MAX-p*10000;
        assert_eq!(validator_range(&row(p),remainder,remainder+1), [u64::MAX]);
        for (p,a,b) in [(p+1,0,1),(p,remainder+1,remainder+2),(p,remainder,remainder+2)] {
            assert!(std::panic::catch_unwind(||validator_range(&row(p),a,b)).is_err());
        }
    }
    #[test]
    fn capacity_failure_precedes_row_arithmetic() {
        // #115 allocation size is rejected for n > 2^60-1. Never request
        // an enormous admitted allocation. Check rejected counts only.
        for n in [1u64<<60,1u64<<61,u64::MAX] {
            let err=std::panic::catch_unwind(||validator_range(&row(u64::MAX),0,n)).unwrap_err();
            let text=err.downcast_ref::<&str>().copied()
                .or_else(||err.downcast_ref::<String>().map(String::as_str)).unwrap();
            assert!(text.contains("capacity overflow"), "{text}");
        }
    }
}

// Public three-word input preserves the observed incoming aggregate and sret ABI.
#[cfg(public_input)]
#[repr(C)]
pub struct Input<'a> { pub row: &'a Row, pub start: u64, pub end: u64 }
#[cfg(public_input)]
#[no_mangle]
pub fn collect_native(input: Input) -> Vec<u64> {
    (input.start..input.end).map(|i| input.row.pdi * 10000 + i).collect()
}

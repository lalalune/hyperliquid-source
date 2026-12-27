
// SPDX-License-Identifier: MIT
//! Static reconstruction of one spot display-name helper.
//!
//! The original source path and the panic coordinates are embedded
//! in the captured image. This model deliberately preserves them.
//! No other line or local type name is an attribution to the original.
//!
//! The two caller sites pass a key and a metadata table. Successful
//! outcome lookup produces a decimal label with a leading plus sign.
//! All other results select a token name, with a special zero key.
//!
//! Only the fields used in these operations are typed. Opaque words
//! put the borrowed table and name at the observed offsets.
//!
//! Build this file from its package root, using the relative path
//! l1/src/spot_meta.rs so rustc emits the same location string.

#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAlloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for SizedAlloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            std::hint::assert_unchecked(l.size() != 0);
            if l.align() <= 16 && l.align() <= l.size() {
                _rjem_malloc(l.size())
            } else {
                _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            _rjem_sdallocx(
                p,
                l.size(),
                if l.align() <= 16 && l.align() <= l.size() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
    }
    #[global_allocator]
    static A: SizedAlloc = SizedAlloc;
}

// This crate is only compiled. Its unresolved lookup has the caller ABI
// observed at 0x421b300. The allocator follows the RE-001 #3906 collector.
use std::mem::{offset_of, size_of};

#[repr(C)]
pub struct Row {
    head: [u64; 6],
    name: String,
    opaque: [u64; 34],
}

#[repr(C)]
pub struct Table {
    head: [u64; 3],
    rows: Vec<Row>,
    extra: [u64; 3],
    source: [u64; 28],
}

const _: () = {
    assert!(size_of::<Row>() == 0x158);
    assert!(offset_of!(Row, name) == 0x30);
    assert!(offset_of!(Table, rows) == 0x18);
    assert!(offset_of!(Table, source) == 0x48);
};

// The target lookup stores the side as 0 or 1, the absence tag as 2
// and the error tag as 3. No error payload enters the returned string.
extern "Rust" {
    fn outcome(meta: &[u64; 28], key: u64) -> Result<Option<(u64, bool)>, u8>;
}

// Same overflow handling as RE-004-i3908-b17-balance-row-and-token-extras,
// harness/l1/src/balance.rs. The fallback saturating addition accounts
// for the second conditional move following the integer addition.
fn add_clamped(a: u64, b: u64) -> u64 {
    let (sum, overflowed) = a.overflowing_add(b);
    if overflowed {
        a.saturating_add(b)
    } else {
        sum
    }
}

#[no_mangle]
pub fn name(key: u64, table: &Table) -> String {
    // The two failure tags both fall back to the metadata lookup.
    let named = match unsafe { outcome(&table.source, key) } {
        Ok(Some(x)) => Some(x),
        _ => None,
    };
    match named {
        Some((index, side)) => {
            format!("+{}", add_clamped(index.saturating_mul(10), side as u64))
        }
        None => {
            let bytes = if key == 0 {
                "USDC".as_bytes().to_vec()
            } else {
                let len = table.rows.len();
                let row = if len == 0 {
                    None
                } else {
                    table.rows.get(key as usize)
                };
                let value = row.unwrap();
                // A live String's allocated region fits within isize::MAX.
                unsafe {
                    std::hint::assert_unchecked(value.name.len() <= isize::MAX as usize);
                }
                value.name.as_bytes().to_vec()
            };
            // The complete bytes come from either a UTF-8 literal or a String.
            unsafe { String::from_utf8_unchecked(bytes) }
        }
    }
}

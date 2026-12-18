// SPDX-License-Identifier: MIT
#![allow(dead_code)]
include!("tags.rs");

use std::mem::ManuallyDrop;

mod allocator {
    #[global_allocator]
    static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

#[repr(C)]
pub struct Row {
    pub words: [u64; 3],
    pub value: u64,
}

// Preserve the niche and keep the shared destructor out of the iterator.
// This private field is only constructed from a live Error.
#[repr(transparent)]
pub struct Failure(ManuallyDrop<Error>);

impl Drop for Failure {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: the field is initialized and is released only here. The
        // wrapper has no other field or automatic drop of the inner value.
        unsafe { ManuallyDrop::drop(&mut self.0) }
    }
}

#[inline(never)]
pub fn validate(rows: &[Row]) -> Result<Vec<&Row>, Failure> {
    rows.iter()
        .map(|row| {
            if row.value > 10_000 {
                Err(Failure(ManuallyDrop::new(Error::E344)))
            } else {
                Ok(row)
            }
        })
        .collect()
}

fn keep<A>() {
    std::hint::black_box(std::ptr::drop_in_place::<A> as unsafe fn(*mut A));
}

fn main() {
    std::hint::black_box(validate as *const ());
    keep::<Inner>();
    keep::<T>();
    keep::<std::io::Error>();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(value: u64) -> Row {
        Row {
            words: [u64::MAX; 3],
            value,
        }
    }

    #[test]
    fn row_layout_and_empty_input() {
        assert_eq!(std::mem::offset_of!(Row, value), 24);
        assert_eq!(std::mem::size_of::<Row>(), 32);
        assert_eq!(std::mem::size_of::<Failure>(), 112);
        assert_eq!(std::mem::size_of::<Option<Failure>>(), 112);
        assert!(matches!(validate(&[]), Ok(v) if v.is_empty()));
    }

    #[test]
    fn inclusive_limit_and_growth_preserve_addresses() {
        let rows = [row(10000), row(0), row(9999), row(1), row(10000)];
        let Ok(out) = validate(&rows) else {
            panic!("valid input")
        };
        assert_eq!(out.len(), rows.len());
        assert!(out.iter().zip(&rows).all(|(a, b)| std::ptr::eq(*a, b)));
    }

    #[test]
    fn reject_first_and_late_failures() {
        for pos in [0, 1, 4, 5] {
            for bad in [10001, u64::MAX] {
                let mut input = [0; 6].map(row);
                input[pos] = row(bad);
                let Err(failure) = validate(&input) else {
                    panic!("limit")
                };
                assert!(matches!(&*failure.0, Error::E344));
            }
        }
    }
}

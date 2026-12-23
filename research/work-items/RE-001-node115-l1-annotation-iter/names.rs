// SPDX-License-Identifier: MIT
// Allocator declarations adapted from RE-001-node115-l1-margin-closure/margin.rs.
#![allow(unsafe_op_in_unsafe_fn)]
use std::alloc::{GlobalAlloc, Layout};
// Static codegen probe. The linked jemalloc implementation is outside this build.
struct Jem;
unsafe extern "C" {
    fn _rjem_realloc(p: *mut u8, s: usize) -> *mut u8;
    fn _rjem_rallocx(p: *mut u8, s: usize, f: i32) -> *mut u8;
    fn _rjem_malloc(s: usize) -> *mut u8;
    fn _rjem_mallocx(s: usize, f: i32) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, s: usize, f: i32);
}
unsafe impl GlobalAlloc for Jem {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.align() <= 16 && l.align() <= l.size() {
            _rjem_malloc(l.size())
        } else {
            _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
        }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, s: usize) -> *mut u8 {
        if l.align() <= 16 && l.align() <= s {
            _rjem_realloc(p, s)
        } else {
            _rjem_rallocx(p, s, l.align().trailing_zeros() as i32)
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let flags = if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        };
        _rjem_sdallocx(p, l.size(), flags)
    }
}
#[global_allocator]
static ALLOC: Jem = Jem;
#[repr(u16)]
pub enum Error {
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    List2(Vec<String>) = 2,
    Dyn3(Box<dyn std::any::Any + Send>) = 3,
    Msg4(String) = 4,
    List5(Vec<String>) = 5,
    Dyn6(Box<dyn std::any::Any + Send>) = 6,
    Msg7(String) = 7,
    List8(Vec<String>) = 8,
    Dyn9(Box<dyn std::any::Any + Send>) = 9,
    Msg10(String) = 10,
    List11(Vec<String>) = 11,
    Dyn12(Box<dyn std::any::Any + Send>) = 12,
    Msg13(String) = 13,
    List14(Vec<String>) = 14,
    Dyn15(Box<dyn std::any::Any + Send>) = 15,
    Msg16(String) = 16,
    List17(Vec<String>) = 17,
    Dyn18(Box<dyn std::any::Any + Send>) = 18,
    Msg19(String) = 19,
    List20(Vec<String>) = 20,
    Dyn21(Box<dyn std::any::Any + Send>) = 21,
    Msg22(String) = 22,
    List23(Vec<String>) = 23,
    Dyn24(Box<dyn std::any::Any + Send>) = 24,
    TooLong = 0x158,
    Last = 0x1a1,
}
pub struct Input {
    category: String,
    description: String,
    keywords: Vec<String>,
    display: Option<String>,
}
pub struct Annotation {
    category: String,
    description: String,
    keywords: Vec<String>,
    display: Option<String>,
    clock: [u32; 3],
}
#[inline(always)]
fn check<const N: usize>(s: String) -> Result<String, Error> {
    if s.len() >= N + 1 {
        Err(Error::TooLong)
    } else {
        Ok(s)
    }
}
#[inline(never)]
pub fn validate(
    Input {
        category,
        description,
        display,
        keywords,
    }: Input,
    clock: [u32; 3],
) -> Result<Annotation, Error> {
    let category = check::<15>(category)?;
    let description = check::<400>(description)?;
    let display = display.map(check::<9>).transpose()?;
    let len = keywords.len();
    let keywords = if len > 2 {
        drop(keywords);
        return Err(Error::TooLong);
    } else {
        keywords
            .into_iter()
            .map(check::<10>)
            .collect::<Result<_, _>>()?
    };
    Ok(Annotation {
        category,
        description,
        display,
        keywords,
        clock,
    })
}

pub fn discard(e: Error) {
    drop(e)
}
pub fn discard_more(e: Option<Error>) {
    drop(e)
}
pub fn discard_vec(v: Vec<Error>) {
    drop(v)
}
pub fn omit(names: std::vec::IntoIter<String>) {
    drop(names)
}

// A second fallible collect keeps the shared cleanup callable by reference.
#[cfg(reuse)]
pub fn nonempty(v: Vec<String>) -> Result<Vec<String>, ()> {
    v.into_iter()
        .map(|s| if s.is_empty() { Err(()) } else { Ok(s) })
        .collect()
}

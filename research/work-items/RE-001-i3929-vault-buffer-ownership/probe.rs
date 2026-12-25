// Compile-only. Layout adapted from src/node115-info-vault-summaries-select/l/src/lib.rs (MIT).n// The tree step and allocator are external ABI models. Never link or run this probe.
#![allow(dead_code)]
use std::ptr::NonNull;
#[repr(C)]
pub struct Tree {
    root: Option<NonNull<u8>>,
    height: usize,
    len: usize,
}
#[derive(Clone, Copy)]
#[repr(u64)]
enum End {
    Empty,
    Full {
        slot: usize,
        node: NonNull<u8>,
        height: usize,
    },
}
#[repr(C)]
struct Drain {
    front: End,
    back: End,
    left: usize,
}
#[repr(C)]
struct Step {
    node: *mut u8,
    height: usize,
    slot: usize,
}
extern "C-unwind" {
    fn next_entry(d: &mut Drain) -> Step;
}
#[inline(never)]
fn dying_next(d: &mut Drain) -> Step {
    unsafe { next_entry(d) }
}
impl Drop for Tree {
    #[inline(always)]
    fn drop(&mut self) {
        let mut iter = match self.root {
            None => Drain {
                front: End::Empty,
                back: End::Empty,
                left: 0,
            },
            Some(node) => {
                let edge = End::Full {
                    node,
                    height: self.height,
                    slot: 0,
                };
                Drain {
                    front: edge,
                    back: edge,
                    left: self.len,
                }
            }
        };
        while !dying_next(&mut iter).node.is_null() {}
    }
}
use std::hint::black_box;

#[derive(Default)]
pub enum VaultRelationship {
    #[default]
    Normal,
    Child,
    Parent {
        child_addresses: Tree,
    },
}

pub struct VaultSummary {
    pub name: String,
    pub vault_address: [u8; 20],
    pub leader: [u8; 20],
    pub tvl: f64,
    pub is_closed: bool,
    pub relationship: VaultRelationship,
    pub create_time_millis: u64,
}
fn main() {
    black_box(std::ptr::drop_in_place::<VaultSummary> as *const ());
    black_box(std::ptr::drop_in_place::<Vec<VaultSummary>> as *const ());
}

use std::alloc::{GlobalAlloc, Layout};
extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn sdallocx(p: *mut u8, size: usize, flags: i32);
}
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        malloc(l.size())
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        std::hint::assert_unchecked(!p.is_null() && l.size() != 0);
        sdallocx(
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
static ALLOCATOR: Jemalloc = Jemalloc;

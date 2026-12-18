#![allow(dead_code)]

#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;

use l1_map::L1Map;
use std::{collections::btree_map::IntoIter, hint::black_box, ptr::drop_in_place};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Layout model for serde_json's owned message, I/O and trivial errors.
enum Code {
    Message(Box<str>),
    Io(std::io::Error),
    Syntax,
    Data,
    Eof,
}
struct Fault(Box<(Code, usize, usize)>);

type Map<const N: usize> = L1Map<u64, [u64; N]>;

#[repr(C)]
struct Entry {
    user: [u8; 20],
    map: Map<4>,
}

fn keep<const N: usize>() {
    black_box(drop_in_place::<Result<Map<N>, Fault>> as *const ());
    black_box(IntoIter::<u64, [u64; N]>::next as *const ());
}

fn main() {
    black_box(drop_in_place::<Code> as *const ());
    keep::<4>();
    #[cfg(not(wide))]
    keep::<22>();
    #[cfg(wide)]
    {
        keep::<13>();
        black_box(drop_in_place::<Result<Wide, Fault>> as *const ());
    }
    black_box(drop_in_place::<Result<Entry, Fault>> as *const ());
}

#[repr(C)]
struct Wide {
    user: [u8; 20],
    map: Map<13>,
}

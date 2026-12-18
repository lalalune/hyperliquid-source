//! Static drop-glue probe for the info query landing pads (MIT).
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::mem::{offset_of, size_of};
use std::ptr::drop_in_place;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// The first two words are not read by the cleanup. Result models a
// capacity niche, without assigning success/error semantics to the cases.
#[repr(C)]
pub struct Timed<T> {
    pub prefix: [u64; 2],
    pub data: T,
}
type Entries<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>;

pub struct Annotation {
    pub text: String,
    pub extra: Option<String>,
    pub tags: Vec<String>,
}

const _: () = {
    assert!(size_of::<Annotation>() == 72);
    assert!(offset_of!(Annotation, text) == 0);
    assert!(offset_of!(Annotation, extra) == 48);
    assert!(offset_of!(Annotation, tags) == 24);
    assert!(size_of::<(String, Annotation)>() == 96);
    assert!(size_of::<(u64, Annotation)>() == 80);
    assert!(offset_of!(Timed<Entries<String, String>>, data) == 16);
};

fn retain<T>() {
    black_box(drop_in_place::<Timed<T>> as unsafe fn(*mut Timed<T>));
}

fn main() {
    retain::<Entries<String, String>>();
    retain::<Entries<String, Annotation>>();
    retain::<Entries<u64, Annotation>>();
}

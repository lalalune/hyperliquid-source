//! JSON reader of the delayed actions, alone in a small crate.
//! Crate split and extra users are build devices found by comparison; they say nothing about the crates of the node.
#![forbid(unsafe_code)]
use fam_a_decode::{misc::{ActionDelayer, DelayedAction}, Time, User};
use std::collections::BTreeMap;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// By-value walk of a tree: a second user of its `dying_next`.
#[inline(never)]
fn walk<K, V>(m: BTreeMap<K, V>) { for row in m { black_box(row); } }

/// Two users of the drop of `io::Error` in the unit of the deserializer, so that the reader opens the drop of `ErrorCode` around it.
mod second {
    type Reader = serde_json::Deserializer<serde_json::de::StrRead<'static>>;
    pub trait KeepIoDrop { fn one<T>(&mut self, e: std::io::Error); fn two<T>(&mut self, e: [std::io::Error; 2]); }
    impl KeepIoDrop for Reader {
        #[inline(never)] fn one<T>(&mut self, e: std::io::Error) { std::hint::black_box(core::mem::size_of::<T>()); drop(e) }
        #[inline(never)] fn two<T>(&mut self, e: [std::io::Error; 2]) { std::hint::black_box(core::mem::size_of::<T>()); drop(e) }
    }
    pub fn keep() {
        std::hint::black_box(<Reader as KeepIoDrop>::one::<u8> as *const ());
        std::hint::black_box(<Reader as KeepIoDrop>::two::<u8> as *const ());
    }
}

#[inline(never)]
fn solo(b: &[u8]) {
    second::keep();
    if let Ok(text) = std::str::from_utf8(b) { let _ = black_box(serde_json::from_str::<ActionDelayer>(text)); }
    walk::<Time, Vec<DelayedAction>>(black_box(BTreeMap::new()));
    walk::<User, usize>(black_box(BTreeMap::new()));
    walk::<User, Time>(black_box(BTreeMap::new()));
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() > 1 { solo(a[1].as_bytes()); }
}

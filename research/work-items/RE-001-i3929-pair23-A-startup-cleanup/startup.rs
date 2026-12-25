// MIT. Compile to objects only. External functions represent observed call boundaries.
// No linked allocator, argument parser, network or executable is provided.
use std::alloc::{GlobalAlloc, Layout};
use std::collections::HashMap;
use std::ffi::OsString;

struct Alloc;
extern "C" {
    // Ordinary reservation supplies at least 16-byte alignment. Special reservation
    // and release use log2(alignment) when the ordinary path cannot be used.
    fn reserve(n: usize) -> *mut u8;
    fn aligned(n: usize, flags: i32) -> *mut u8;
    fn release(p: *mut u8, n: usize, flags: i32);
}
fn flags(l: Layout) -> i32 {
    if l.align() <= 8 || (l.align() == 16 && l.size() >= 16) {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}
// Requires matching size, alignment, provenance and non-unwinding contracts
// from the unlinked callbacks. The aligned reservation is outside the four frames.
unsafe impl GlobalAlloc for Alloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(l) {
            0 => reserve(l.size()),
            f => aligned(l.size(), f),
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        release(p, l.size(), flags(l));
    }
}
#[global_allocator]
static ALLOC: Alloc = Alloc;

// Field order is drop order. rustc selects the physical layout separately.
pub struct Item {
    pub count: u64,
    pub indices: Vec<usize>,
    pub values: Vec<OsString>,
}
pub struct Matches {
    pub items: HashMap<&'static str, Item>,
    pub child: Option<Box<Child>>,
    pub usage: Option<String>,
}
pub struct Child {
    pub name: String,
    pub matches: Matches,
}
// Opaque storage and niche stand-ins, not implementations of these helpers.
#[repr(align(8))]
pub struct App(pub [u8; 592]);
pub struct Error(pub [u64; 7]);
pub enum Command {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
    I,
    J,
    K,
    L,
    M,
    N,
    O,
    P([u64; 14]),
}
pub struct Config {
    pub command: Command,
    pub key: Option<String>,
    pub chain: u8,
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Matches>() == 80 && offset_of!(Matches, usage) == 0);
    assert!(offset_of!(Matches, items) == 24 && offset_of!(Matches, child) == 72);
    assert!(size_of::<Child>() == 104 && offset_of!(Child, matches) == 24);
    assert!(size_of::<(&str, Item)>() == 72);
    assert!(size_of::<Result<Matches, Error>>() == 80);
    assert!(size_of::<Result<Config, Error>>() == 152 && offset_of!(Config, key) == 120);
    assert!(offset_of!(Config, chain) == 144);
};
extern "Rust" {
    fn build(name: String) -> App;
    fn augment(a: App) -> App;
    fn parse(a: App) -> Result<Matches, Error>;
    fn select(m: &Matches) -> Config;
}
mod entry {
    use super::*;
    // Keep two address-dependent reads instead of constant-folded stores. No writes.
    // This object is writable, unlike the target literal. Compare the seven bytes only.
    #[used]
    static mut APP_NAME: [u8; 7] = *b"hl-node";

    /// # Safety
    /// Requires ABI-compatible callbacks with valid owned values. APP_NAME must
    /// remain the initialized UTF-8 bytes throughout the call.
    #[no_mangle]
    pub unsafe fn startup() -> Result<Config, Error> {
        let name = std::str::from_utf8_unchecked(&*(&raw const APP_NAME));
        parse(augment(build(name.to_owned()))).map(|m| select(&m))
    }
}
use entry::startup;

// Other uses keep shared drop implementations emitted. Never run these functions.
#[no_mangle]
pub fn release_many(it: Vec<Box<Child>>) {
    drop(it);
}
#[no_mangle]
pub fn drop_args(it: Vec<HashMap<&'static str, Item>>) {
    drop(it);
}
#[no_mangle]
pub fn drop_pair(it: [HashMap<&'static str, Item>; 2]) {
    drop(it);
}
fn main() {
    std::hint::black_box(startup as *const ());
    std::hint::black_box(release_many as *const ());
    std::hint::black_box(drop_args as *const ());
    std::hint::black_box(drop_pair as *const ());
}

#[used]
static RELEASE: unsafe fn(*mut Matches) = std::ptr::drop_in_place;

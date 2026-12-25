//! Node #115 0x2479560: <BTreeMap<[u8; 20], Val> as Drop>::drop with Val = { Vec<Elem>, 88 B }, Elem 144 B owning a String at +0x20.
//! Key and value sizes come from the target (leaf 0x5b8 B, internal 0x618 B, value stride 0x70, element 0x90). Field names are invented.
use std::collections::BTreeMap;
use std::hint::black_box;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Elem { pub head: [u64; 4], pub name: String, pub tail: [u64; 11] }
#[repr(C)]
pub struct Val { pub items: Vec<Elem>, pub rest: [u64; 11] }

#[inline(never)]
pub fn total(m: BTreeMap<[u8; 20], Val>) -> u64 { let mut t = 0; for (k, v) in m { t ^= k[0] as u64 ^ v.rest[0]; } t }

#[unsafe(no_mangle)]
pub extern "C" fn drive(a: &mut BTreeMap<[u8; 20], Val>, b: &mut BTreeMap<[u8; 20], Val>) -> u64 {
    let x = black_box(a.len() as u64);
    drop(std::mem::take(b));
    x
}

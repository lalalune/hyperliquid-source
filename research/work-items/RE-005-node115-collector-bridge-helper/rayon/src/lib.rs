// SPDX-License-Identifier: MIT
// Isolated layout experiment for the #115 collector at 0x3713300. The extern
// functions are never defined: only the object code of the rayon instance is compared.
use rayon::prelude::*;
type Address = [u8; 20];
pub type Item = Result<Address, Error>;
include!("tags.rs");
/**/ #[repr(C, align(16))] pub struct Record { index: usize, opaque: [u8; 88] }
extern "Rust" { fn release(e: &mut Error); fn ext(a: &[u64; 30], c: u8, x: &Context, s: &[u64; 9], o: &mut std::mem::MaybeUninit<Item>); }
impl Drop for Error { fn drop(&mut self) { drop_error(self) } }
/**/ #[inline(never)] fn drop_error(e: &mut Error) { unsafe { release(e) } }
/**/ #[repr(C)] pub struct Signed { expiry: Option<u64>, action: [u64; 30], signature: [u64; 9], nonce: u64, vault: Option<Address>, frontend: bool }
/**/ #[repr(C)] pub struct Context { expiry: Option<u64>, nonce: u64, vault: Option<Address> }
/**/ #[inline(never)] fn process(a: &[u64; 30], c: u8, x: Context, s: &[u64; 9]) -> Item {
    let mut o = std::mem::MaybeUninit::uninit();
    unsafe { ext(a, c, &x, s, &mut o); o.assume_init() }
}
/**/ #[no_mangle] pub fn batch(actions: &[Signed], chain: u8) -> Vec<Item> {
    actions.par_iter().map(|a| process(&a.action, chain, Context { vault: a.vault, expiry: a.expiry, nonce: a.nonce }, &a.signature)).collect()
}
mod galloc { use tikv_jemallocator::Jemalloc; #[global_allocator] static GLOBAL: Jemalloc = Jemalloc; }

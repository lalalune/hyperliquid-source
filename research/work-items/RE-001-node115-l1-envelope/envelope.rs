// SPDX-License-Identifier: MIT
use action::{
    types::{Address, Nonce, Plain, Signature},
    Action,
};
use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Envelope {
    #[serde(skip)]
    _marker: std::cell::UnsafeCell<()>,
    signature: Signature,
    #[serde(skip_serializing_if = "Option::is_none")]
    vault_address: Option<Address>,
    action: Action,
    #[serde(skip_serializing_if = "is_false")]
    is_frontend: bool,
    nonce: Nonce,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_after: Option<Plain<u64>>,
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Envelope>() == 0x168);
    assert!(offset_of!(Envelope, action) == 0x10);
    assert!(offset_of!(Envelope, signature) == 0x100);
    assert!(offset_of!(Envelope, nonce) == 0x148);
    assert!(offset_of!(Envelope, expires_after) == 0);
    assert!(offset_of!(Envelope, is_frontend) == 0x165);
    assert!(offset_of!(Envelope, vault_address) == 0x150);
};

#[no_mangle]
pub fn borrowed(input: &Vec<Batch>, out: &mut Vec<u8>) -> Result<(), Error> {
    input.serialize(&mut Serializer::new(out))
}
#[no_mangle]
pub fn owned(input: &Vec<Batch>, out: Vec<u8>) -> Result<Vec<u8>, Error> {
    let mut writer = Serializer::new(out);
    input.serialize(&mut writer)?;
    Ok(writer.into_inner())
}
fn is_false(flag: &bool) -> bool {
    !*flag
}
use std::alloc::{GlobalAlloc, Layout};
// Static codegen probe. The linked jemalloc implementation is outside this build.
struct Jem;
extern "C" {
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

#[derive(Serialize)]
pub struct Batch {
    signed_actions: Vec<Envelope>,
    broadcaster: Address,
    broadcaster_nonce: Nonce,
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Batch>() == 56);
    assert!(offset_of!(Batch, signed_actions) == 0);
    assert!(offset_of!(Batch, broadcaster_nonce) == 24);
    assert!(offset_of!(Batch, broadcaster) == 32);
};

//! Stand-ins for the Ethereum types that 0x41d5d90 touches. Offsets come from node #115; field names
//! follow the published Ethereum header. The bodies of the root and hash functions are not recovered code.
use std::sync::atomic::AtomicPtr;
pub struct Vtable {
    pub clone: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Bytes,
    pub to_vec: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Vec<u8>,
    pub to_mut: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Vec<u8>,
    pub is_unique: unsafe fn(&AtomicPtr<()>) -> bool,
    pub drop: unsafe fn(&mut AtomicPtr<()>, *const u8, usize),
}
pub struct Bytes { ptr: *const u8, len: usize, data: AtomicPtr<()>, vtable: &'static Vtable }
impl Drop for Bytes {
    #[inline]
    fn drop(&mut self) { unsafe { (self.vtable.drop)(&mut self.data, self.ptr, self.len) } }
}
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct B256(pub [u8; 32]);
pub const EMPTY_ROOT: B256 = B256([
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e,
    0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21]);
// Offsets come from the target: +0x40 extra data, +0x80 ommers, +0xa0 state, +0xc0 transactions,
// +0x220 number, +0x27c withdrawals.
#[repr(C)]
pub struct Header {
    a: [u64; 8],
    pub extra_data: Bytes,
    b: [u64; 4],
    pub ommers_hash: B256,
    pub state_root: B256,
    pub transactions_root: B256,
    c: [u64; 40],
    pub number: u64,
    d: [u32; 21],
    pub withdrawals_root: Option<B256>,
    e: [u8; 95],
    f: [u32; 1],
}
const _: () = assert!(std::mem::size_of::<Header>() == 0x300);
const _: () = assert!(std::mem::offset_of!(Header, withdrawals_root) == 0x27c);
const _: () = assert!(std::mem::offset_of!(Header, number) == 0x220);
const _: () = assert!(std::mem::offset_of!(Header, ommers_hash) == 0x80);
impl Header {
    #[inline(never)]
    pub fn hash_slow(&self) -> B256 {
        let mut h = [0u8; 32];
        for (i, x) in self.c.iter().enumerate() { h[i % 32] ^= *x as u8; }
        B256(h)
    }
}
#[derive(Clone, Copy)]
pub struct Withdrawal { pub index: u64, pub validator_index: u64, pub address: [u8; 20], pub amount: u64 }
#[repr(C, align(16))]
pub struct TransactionSigned { pub input: Bytes, pub access_list: Vec<Vec<u8>>, pub auth_list: Vec<Vec<u8>>, pub rest: [u64; 32] }
pub trait Item { fn mix(&self) -> u8; }
impl Item for Header { #[inline(never)] fn mix(&self) -> u8 { self.number as u8 } }
impl Item for TransactionSigned { #[inline(never)] fn mix(&self) -> u8 { self.rest[0] as u8 } }
impl Item for Withdrawal { #[inline(never)] fn mix(&self) -> u8 { self.index as u8 } }
// Stand-in for the root builders. Not marked: like the real ones it stays out of line by size.
pub fn root<T: Item>(v: &[T]) -> B256 {
    let mut h = [0u8; 32];
    let mut t: Vec<Vec<u8>> = Vec::new();
    for x in v { let mut e = Vec::new(); e.push(x.mix()); e.push(x.mix() ^ 1); t.push(e); }
    while t.len() > 1 {
        let mut n = Vec::new();
        for p in t.chunks(2) { let mut e = p[0].clone(); for q in &p[1..] { e.extend_from_slice(q); } e.push(e.len() as u8); n.push(e); }
        t = n;
    }
    for x in &t { for (i, y) in x.iter().enumerate() { h[i % 32] ^= *y; } }
    B256(h)
}

// ABI model of node #115 0x38c2a40 (EVM state: store one account, 953 bytes). MIT.
// Types are layout models; the callees are extern declarations behind never-inlined local wrappers.
#![feature(core_intrinsics)]
#![allow(internal_features, improper_ctypes)]
use std::alloc::{GlobalAlloc, Layout};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering, fence};

type W = [u64; 4];
type Address = [u8; 20];
const KECCAK_EMPTY: W = [0x3c23f7860146d2c5, 0xc003c7dcb27d7e92, 0x3b2782ca53b600e5, 0x70a4855d04d8fa7b];
const ZERO: W = [0; 4];

unsafe extern "C" {
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
    fn rocksdb_pinnableslice_destroy(p: *mut u8);
}
struct Jem;
unsafe impl GlobalAlloc for Jem {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { unsafe { mallocx(l.size(), if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 }) } }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { unsafe { sdallocx(p, l.size(), if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 }) } }
}
#[global_allocator]
static A: Jem = Jem;

#[repr(C)]
pub struct Code { _p: [u64; 7], ptr: *const u8, len: usize, hash: OnceLock<W> }
#[repr(C)]
struct Inner { strong: AtomicUsize, weak: AtomicUsize, data: Code }
pub struct Bc(std::ptr::NonNull<Inner>);
impl Bc {
    fn inner(&self) -> &Inner { unsafe { self.0.as_ref() } }
    fn hash(&self) -> &W { self.inner().data.hash.get_or_init(|| unsafe { ext_keccak(self) }) }
    fn is_empty(&self) -> bool { self.inner().data.len == 0 }
}
impl Clone for Bc {
    #[inline]
    fn clone(&self) -> Bc {
        let old = self.inner().strong.fetch_add(1, Ordering::Relaxed);
        if old > isize::MAX as usize { std::intrinsics::abort() }
        Bc(self.0)
    }
}
impl Drop for Bc {
    #[inline]
    fn drop(&mut self) {
        if self.inner().strong.fetch_sub(1, Ordering::Release) != 1 { return; }
        fence(Ordering::Acquire);
        unsafe { ext_drop_slow(self) }
    }
}

pub struct Error { message: String }
pub struct Pinned(*mut u8);
impl Drop for Pinned { fn drop(&mut self) { unsafe { rocksdb_pinnableslice_destroy(self.0) } } }
pub struct Db([u64; 4]);
#[repr(C)]
pub struct Holder { _p: [u64; 8], db: &'static Db }
impl Holder { #[inline] fn get(&self, key: Vec<u8>) -> Result<Option<Pinned>, Error> { unsafe { get_pinned(self.db, key) } } }
pub struct Codes([u64; 4]);
pub struct Pfx([u64; 3]);
pub struct Slots([u64; 4]);
#[repr(C)]
pub struct State { _a: [u8; 0x908], codes: Codes, pfx: Pfx, db: &'static Holder, _b: [u8; 0x1210 - 0x948], slots: Slots }

#[repr(C)]
pub struct Info { balance: W, code_hash: W, nonce: u64, code: Option<Bc> }
#[repr(C)]
#[derive(PartialEq)]
pub struct Account { balance: W, code_hash: W, nonce: u64 }
const EMPTY: Account = Account { balance: ZERO, code_hash: KECCAK_EMPTY, nonce: 0 };

unsafe extern "Rust" {
    fn ext_keccak(c: &Bc) -> W;
    fn ext_drop_slow(c: &mut Bc);
    fn ext_prefix(p: &Pfx, h: W) -> Vec<u8>;
    fn ext_get_pinned(db: &Db, key: Vec<u8>) -> Result<Option<Pinned>, Error>;
    fn ext_replace_code(t: &mut Codes, h: &W, c: &Bc);
    fn ext_change(t: &mut State, k: &Address, v: &Account);
    fn ext_remove_account(t: &mut State, k: &Address) -> bool;
    fn ext_remove_batch(t: &mut Slots, prefix: &[u8]) -> usize;
}
#[inline(never)] unsafe fn bc_drop_slow(c: &mut Bc) { unsafe { ext_drop_slow(c) } }
#[inline(never)] unsafe fn prefix(p: &Pfx, h: W) -> Vec<u8> { unsafe { ext_prefix(p, h) } }
#[inline(never)] unsafe fn get_pinned(db: &Db, key: Vec<u8>) -> Result<Option<Pinned>, Error> { unsafe { ext_get_pinned(db, key) } }
#[inline(never)] unsafe fn replace_code(t: &mut Codes, h: &W, c: &Bc) { unsafe { ext_replace_code(t, h, c) } }
#[inline(never)] unsafe fn change(t: &mut State, k: &Address, v: &Account) { unsafe { ext_change(t, k, v) } }
#[inline(never)] unsafe fn remove_account(t: &mut State, k: &Address) -> bool { unsafe { ext_remove_account(t, k) } }
#[inline(never)] unsafe fn remove_batch(t: &mut Slots, prefix: &[u8]) -> usize { unsafe { ext_remove_batch(t, prefix) } }


#[inline]
fn normalize(info: Info) -> (Account, Option<Bc>) {
    let Info { nonce, code_hash, code, balance } = info;
    let code = code.filter(|c| !c.is_empty());
    let code_hash = match &code {
        Some(c) if code_hash == KECCAK_EMPTY || code_hash == ZERO => *c.hash(),
        _ if code_hash == ZERO => KECCAK_EMPTY,
        _ => code_hash,
    };
    (Account { balance, code_hash, nonce }, code)
}
#[inline]
unsafe fn put_code(t: &mut Codes, h: &W, code: &Bc) {
    unsafe { replace_code(t, h, &code.clone()) }
}

#[no_mangle]
pub unsafe fn other_batch(t: &mut Slots, p: &[u8]) -> usize { unsafe { remove_batch(t, p) } }

#[no_mangle]
pub unsafe fn put_account(s: &mut State, addr: &Address, info: Info) -> Account {
    let (acct, code) = normalize(info);
    let hash = &acct.code_hash;
    if let Some(code) = code {
        let _ = s.db.get(unsafe { prefix(&s.pfx, *hash) });
        unsafe { put_code(&mut s.codes, hash, &code) };
    }
    if { let h = *hash; (acct.balance == ZERO) & (acct.nonce == 0) && h == KECCAK_EMPTY } {
        unsafe { remove_account(s, addr) };
        let a = *addr;
        unsafe { remove_batch(&mut s.slots, &a) };
    } else {
        unsafe { change(s, addr, &acct) };
    }
    acct
}

fn main() { std::hint::black_box([put_account as *const (), other_batch as *const ()]); }

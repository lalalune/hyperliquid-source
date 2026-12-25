//! Clearinghouse lookups. They are in a crate of their own because the node drops the error of `get` with another copy of the drop glue than the
//! wrappers use for theirs, and calls `at` across a crate boundary.
use l1err::L1Error;
use std::hint::black_box;

#[repr(C)]
pub struct Dex {
    pub a: [u64; 0x378 / 8],
    /// Absent when the word at +0x378 is `i64::MIN`: no cap for this DEX.
    pub deployer: Option<Vec<u64>>,
    _b: [u8; 0x488 - 0x390],
    pub cap: u64,
    _c: [u8; 0x4a8 - 0x490],
    pub used: i64,
    _d: [u8; 0x509 - 0x4b0],
    pub mode: u8,
    _e: [u8; 6],
}
const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(Dex, deployer) == 0x378 && at!(Dex, cap) == 0x488 && at!(Dex, used) == 0x4a8 && at!(Dex, mode) == 0x509 && std::mem::size_of::<Dex>() == 0x510);
};
impl Dex {
    /// 0x447c3b0: value of an account in this clearinghouse.
    #[inline(never)]
    pub fn net_value(&self, user: &[u8; 20], kind: u32, mode: u8) -> i64 {
        if black_box(false) { panic!() }
        black_box((self as *const Dex, user, kind, mode));
        black_box(1)
    }
}

/// `l1/src/dex_registry/clearinghouses.rs:11:29`
pub fn get(dexs: &Vec<Dex>, dex: usize) -> &Dex {
    dexs.get(dex).ok_or(L1Error::NoDex).unwrap()
}

/// 0x446b370
#[inline(never)]
pub fn at(dexs: &Vec<Dex>, dex: usize) -> &Dex {
    if black_box(false) { panic!() }
    &black_box(dexs)[dex]
}

/// Another user of the drop glue in this crate, so that the crate keeps a copy.
#[inline(never)]
pub fn discard(e: L1Error) {
    drop(e);
}

//! Stand-in Ethereum primitive and transaction types (layout model only). MIT.
use std::sync::atomic::AtomicPtr;

pub struct Vtable {
    pub clone: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Bytes,
    pub to_vec: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Vec<u8>,
    pub to_mut: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Vec<u8>,
    pub is_unique: unsafe fn(&AtomicPtr<()>) -> bool,
    pub drop: unsafe fn(&mut AtomicPtr<()>, *const u8, usize),
}

pub struct Bytes {
    ptr: *const u8,
    len: usize,
    data: AtomicPtr<()>,
    vtable: &'static Vtable,
}
impl Drop for Bytes {
    #[inline]
    fn drop(&mut self) {
        unsafe { (self.vtable.drop)(&mut self.data, self.ptr, self.len) }
    }
}

#[repr(C)]
pub struct Header {
    pub a: [u64; 8],
    pub extra_data: Bytes,
    pub b: [u64; 84],
}
impl Header {
    /// Stand-in for the keccak header hash.
    #[inline(never)]
    pub fn hash_slow(&self) -> [u8; 32] {
        let mut h = [0u8; 32];
        for (i, x) in self.b.iter().enumerate() {
            h[i % 32] ^= *x as u8;
        }
        h
    }
}

#[derive(Clone, Copy)]
pub struct Withdrawal {
    pub index: u64,
    pub validator_index: u64,
    pub address: [u8; 20],
    pub amount: u64,
}

/// Node-side signed transaction (0x150 bytes, 16-byte aligned).
#[repr(C, align(16))]
pub struct TransactionSigned {
    pub input: Bytes,
    pub access_list: Vec<Vec<u8>>,
    pub auth_list: Vec<Vec<u8>>,
    pub rest: [u64; 32],
}
/// Wire transaction (0x130 bytes, 16-byte aligned).
#[repr(C, align(16))]
pub struct TransactionSignedWire {
    pub input: Bytes,
    pub access_list: Vec<Vec<u8>>,
    pub auth_list: Vec<Vec<u8>>,
    pub rest: [u64; 28],
}
impl From<TransactionSigned> for TransactionSignedWire {
    #[inline(never)]
    fn from(t: TransactionSigned) -> Self {
        let mut rest = [0u64; 28];
        rest.copy_from_slice(&t.rest[..28]);
        TransactionSignedWire { input: t.input, access_list: t.access_list, auth_list: t.auth_list, rest }
    }
}
impl From<TransactionSignedWire> for TransactionSigned {
    #[inline(never)]
    fn from(t: TransactionSignedWire) -> Self {
        let mut rest = [0u64; 32];
        rest[..28].copy_from_slice(&t.rest);
        TransactionSigned { input: t.input, access_list: t.access_list, auth_list: t.auth_list, rest }
    }
}

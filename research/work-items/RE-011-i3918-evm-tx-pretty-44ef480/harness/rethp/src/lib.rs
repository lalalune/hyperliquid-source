//! Stand-in reth/alloy block types (layout model only). MIT.
use serde::ser::{SerializeSeq, SerializeStruct};
use serde::{Serialize, Serializer};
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
impl Clone for Bytes {
    #[inline]
    fn clone(&self) -> Bytes {
        unsafe { (self.vtable.clone)(&self.data, self.ptr, self.len) }
    }
}
impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.len as u64)
    }
}

#[derive(Clone)]
#[repr(C)]
pub struct BlockHeader {
    pub a: [u64; 8],
    pub extra_data: Bytes,
    pub b: [u64; 90],
}

#[repr(C)]
pub struct Header {
    pub a: [u64; 8],
    pub extra_data: Bytes,
    pub b: [u64; 84],
}
impl Serialize for Header {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Header", 3)?;
        st.serialize_field("a", &self.a[..])?;
        st.serialize_field("extraData", &self.extra_data)?;
        st.serialize_field("b", &self.b[..])?;
        st.end()
    }
}

#[repr(C)]
pub struct SealedHeader {
    pub header: Header,
    pub hash: [u8; 32],
}
impl Serialize for SealedHeader {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SealedHeader", 2)?;
        st.serialize_field("hash", &self.hash)?;
        st.serialize_field("header", &self.header)?;
        st.end()
    }
}

#[derive(Clone)]
pub struct Tx {
    pub input: Vec<u8>,
    pub sig: [u64; 4],
}
impl Serialize for Tx {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Tx", 2)?;
        st.serialize_field("chainId", &self.sig[0])?;
        st.serialize_field("nonce", &self.sig[1])?;
        st.end()
    }
}

#[derive(Clone, Copy, Serialize)]
pub struct Withdrawal {
    pub index: u64,
    pub validator_index: u64,
    pub address: [u8; 20],
    pub amount: u64,
}

#[derive(Clone)]
pub struct Block {
    pub header: BlockHeader,
    pub body: Vec<Tx>,
    pub ommers: Vec<BlockHeader>,
    pub withdrawals: Option<Vec<Withdrawal>>,
}

pub struct BlockBody {
    pub transactions: Vec<Tx>,
    pub ommers: Vec<Header>,
    pub withdrawals: Option<Vec<Withdrawal>>,
}
impl Serialize for BlockBody {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("BlockBody", 3)?;
        st.serialize_field("transactions", &self.transactions)?;
        st.serialize_field("ommers", &self.ommers)?;
        st.serialize_field("withdrawals", &self.withdrawals)?;
        st.end()
    }
}

#[derive(Serialize)]
#[repr(C)]
pub struct SealedBlock {
    pub header: SealedHeader,
    pub body: BlockBody,
}

fn header(h: BlockHeader) -> Header {
    let mut b = [0u64; 84];
    b.copy_from_slice(&h.b[..84]);
    Header { a: h.a, extra_data: h.extra_data, b }
}

impl Block {
    #[inline]
    pub fn seal_slow(self) -> SealedBlock {
        let mut hash = [0u8; 32];
        for (i, x) in self.header.b.iter().enumerate() {
            hash[i % 32] ^= *x as u8;
        }
        SealedBlock {
            header: SealedHeader { header: header(self.header), hash },
            body: BlockBody {
                transactions: self.body,
                ommers: self.ommers.into_iter().map(header).collect(),
                withdrawals: self.withdrawals,
            },
        }
    }
}

pub fn seq<S: Serializer, T: Serialize>(s: S, v: &[T]) -> Result<S::Ok, S::Error> {
    let mut q = s.serialize_seq(Some(v.len()))?;
    for x in v {
        q.serialize_element(x)?;
    }
    q.end()
}

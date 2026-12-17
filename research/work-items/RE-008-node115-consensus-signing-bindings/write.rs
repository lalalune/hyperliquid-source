#![forbid(unsafe_code)]
#![allow(dead_code)]
//! RE-008-node115-consensus-signing-bindings. Independent reconstruction.
//! Linux x86-64 node #115. SHA-256
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
//!
//! A functional comparison unit. The result layout, writer prefix and
//! compact integer branches follow the pinned consensus encoding ABI.
//! This unit covers the signature view, peer and status payloads and
//! their collection, option and integer writers. The structures denote
//! the observed ABI views. They are independent of the public crate's
//! logical signing input and exclude the variant byte and domain.
//!
//! The error layout follows the earlier consensus encode packet. Its
//! discriminant is used even for sinks that only return success here.
//! The filename used for rustc and the position of the checked size add
//! correspond to the Location at 0x64b0ef0. The source was written here.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

/// Eight-variant `bincode-fork` encode error (`Ok(())` discriminant = 8, size = 32 bytes).
#[derive(Debug)]
pub enum EncodeError {
    UnexpectedEnd,
    SizeOverflow,
    AllocationFailed,
    Io { inner: std::io::Error, index: usize },
    Other(&'static str),
    OtherString(String),
    InvalidSystemTime { duration: Duration },
    Serde(String),
}

/// Both sinks emit the same address bytes. The set count loop inlines
/// the twenty-byte increment while the set write loop calls the leaf.
pub trait Writer {
    const INLINE_SET_KEY: bool;
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError>;
    fn write_u64(&mut self, v: u64) -> Result<(), EncodeError>;
}

#[repr(C)]
pub struct VecWriter {
    pub buf: Vec<u8>,
}

#[repr(C)]
pub struct SizeWriter {
    pub bytes_written: usize,
}

impl Writer for VecWriter {
    const INLINE_SET_KEY: bool = false;

    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    #[inline(always)]
    fn write_u64(&mut self, v: u64) -> Result<(), EncodeError> {
        compact(self, v)
    }
}

impl Writer for SizeWriter {
    const INLINE_SET_KEY: bool = true;

    #[inline(always)]
    fn write_u64(&mut self, v: u64) -> Result<(), EncodeError> {
        compact(self, v)
    }

    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.bytes_written += bytes.len();
        Ok(())
    }
}

#[inline(never)]
fn compact<W: Writer>(w: &mut W, v: u64) -> Result<(), EncodeError> {
    if v < 251 {
        w.write(&[v as u8])
    } else if v <= u16::MAX as u64 {
        w.write(&[251])?;
        w.write(&(v as u16).to_le_bytes())
    } else if v <= u32::MAX as u64 {
        w.write(&[252])?;
        w.write(&(v as u32).to_le_bytes())
    } else {
        w.write(&[253])?;
        w.write(&v.to_le_bytes())
    }
}

#[repr(C)]
pub struct Buffer<W> {
    pub header: [u64; 2],
    pub writer: W,
}
pub type EncVec = Buffer<VecWriter>;
pub type EncSize = Buffer<SizeWriter>;

pub trait Encoder {
    type W: Writer;
    fn writer(&mut self) -> &mut Self::W;
    fn enc_addr20(&mut self, a: &[u8; 20]) -> Result<(), EncodeError>;
    fn set_key(&mut self, a: &[u8; 20]) -> Result<(), EncodeError>;
    fn enc_variant_u32(&mut self, k: &u32) -> Result<(), EncodeError>;
}
impl<W: Writer> Encoder for Buffer<W> {
    type W = W;
    #[inline(always)]
    fn set_key(&mut self, a: &[u8; 20]) -> Result<(), EncodeError> {
        if W::INLINE_SET_KEY {
            self.writer().write(a)?;
        } else {
            self.enc_addr20(a)?;
        }
        Ok(())
    }
    #[inline(always)]
    fn writer(&mut self) -> &mut W {
        &mut self.writer
    }
    #[inline(always)]
    fn enc_addr20(&mut self, a: &[u8; 20]) -> Result<(), EncodeError> {
        address(a, self)?;
        Ok(())
    }
    #[inline(always)]
    fn enc_variant_u32(&mut self, k: &u32) -> Result<(), EncodeError> {
        word32(k, self)
    }
}
#[inline(never)]
pub fn address<W: Writer>(p: &[u8; 20], e: &mut Buffer<W>) -> Result<(), EncodeError> {
    e.writer().write(p)
}
#[inline(never)]
pub fn word32<W: Writer>(p: &u32, e: &mut Buffer<W>) -> Result<(), EncodeError> {
    let v = *p;
    if v < 251 {
        e.writer().write(&[v as u8])?;
    } else if v <= u16::MAX as u32 {
        e.writer().write(&[251])?;
        e.writer().write(&(v as u16).to_le_bytes())?;
    } else {
        e.writer().write(&[252])?;
        e.writer().write(&v.to_le_bytes())?;
    }
    Ok(())
}
pub trait Encode {
    fn encode<E: Encoder>(&self, enc: &mut E) -> Result<(), EncodeError>;
}

impl Encode for u8 {
    #[inline(always)]
    fn encode<E: Encoder>(&self, enc: &mut E) -> Result<(), EncodeError> {
        enc.writer().write(&[*self])?;
        Ok(())
    }
}

impl Encode for u64 {
    #[inline(always)]
    fn encode<E: Encoder>(&self, enc: &mut E) -> Result<(), EncodeError> {
        enc.writer().write_u64(*self)?;
        Ok(())
    }
}

#[repr(transparent)]
pub struct Addr20(pub [u8; 20]);
impl Encode for Addr20 {
    #[inline(always)]
    fn encode<E: Encoder>(&self, enc: &mut E) -> Result<(), EncodeError> {
        enc.enc_addr20(&self.0)
    }
}

impl<A: Encode, B: Encode> Encode for (A, B) {
    #[inline(always)]
    fn encode<E: Encoder>(&self, enc: &mut E) -> Result<(), EncodeError> {
        self.0.encode(enc)?;
        self.1.encode(enc)?;
        Ok(())
    }
}

impl<T: Encode> Encode for Option<T> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, enc: &mut E) -> Result<(), EncodeError> {
        match self {
            None => {
                enc.writer().write(&[0])?;
                Ok(())
            }
            Some(v) => {
                enc.writer().write(&[1])?;
                v.encode(enc)?;
                Ok(())
            }
        }
    }
}

/// Preserve the same multi-element-type allocation ABI as the node.
pub fn extend_words(v64: &mut Vec<u64>, s: &[u64]) {
    v64.extend_from_slice(s);
}

impl Encode for [u8; 20] {
    #[inline(always)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        e.writer().write(self)?;
        Ok(())
    }
}
#[repr(C)]
pub struct SignatureView<'a> {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub recovery: &'a u8,
}

impl Encode for SignatureView<'_> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, enc: &mut E) -> Result<(), EncodeError> {
        self.r[0].encode(enc)?;
        self.r[1].encode(enc)?;
        self.r[2].encode(enc)?;
        self.r[3].encode(enc)?;
        self.s[0].encode(enc)?;
        self.s[1].encode(enc)?;
        self.s[2].encode(enc)?;
        self.s[3].encode(enc)?;
        self.recovery.encode(enc)?;
        Ok(())
    }
}
pub fn write_signature(p: &SignatureView<'_>, e: &mut EncVec) -> Result<(), EncodeError> {
    p.encode(e)
}

#[repr(C)]
pub struct SignedPair(pub i64, pub u64);
impl Encode for SignedPair {
    #[inline(always)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let n = if self.0 < 0 {
            !(self.0 as u64) * 2 + 1
        } else {
            (self.0 as u64) * 2
        };
        n.encode(e)?;
        self.1.encode(e)?;
        Ok(())
    }
}
#[repr(C)]
pub struct Peer {
    pub value: u64,
    pub first: Addr20,
    pub second: Addr20,
    pub code: u32,
}
impl Encode for Peer {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        self.first.encode(e)?;
        self.second.encode(e)?;
        e.enc_variant_u32(&self.code)?;
        self.value.encode(e)?;
        Ok(())
    }
}
pub fn write_peer(p: &Peer, e: &mut EncVec) -> Result<(), EncodeError> {
    p.encode(e)
}

#[repr(C)]
pub struct Status {
    pub snapshot: Option<Snapshot>,
    pub w: u64,
    pub pair: SignedPair,
    pub a: Addr20,
    pub k: u32,
}
impl Encode for Status {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        self.a.encode(e)?;
        self.w.encode(e)?;
        e.enc_variant_u32(&self.k)?;
        self.pair.encode(e)?;
        self.snapshot.encode(e)?;
        Ok(())
    }
}
pub fn write_status(p: &Status, e: &mut EncVec) -> Result<(), EncodeError> {
    p.encode(e)
}

impl Encode for VecDeque<([u8; 20], u64)> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let len = self.len();
        e.writer().write_u64(len as u64)?;
        for pair in self {
            pair.encode(e)?;
        }
        Ok(())
    }
}
pub fn write_ring(p: &VecDeque<([u8; 20], u64)>, e: &mut EncVec) -> Result<(), EncodeError> {
    p.encode(e)
}

impl Encode for BTreeMap<[u8; 20], u64> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let len = self.len();
        e.writer().write_u64(len as u64)?;
        for (a, n) in self {
            e.enc_addr20(a)?;
            n.encode(e)?;
        }
        Ok(())
    }
}
pub fn write_tree(p: &BTreeMap<[u8; 20], u64>, e: &mut EncVec) -> Result<(), EncodeError> {
    p.encode(e)
}
impl Encode for BTreeSet<[u8; 20]> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let len = self.len();
        e.writer().write_u64(len as u64)?;
        for a in self {
            e.set_key(a)?;
        }
        Ok(())
    }
}
pub fn write_set(
    p: &std::collections::BTreeSet<[u8; 20]>,
    e: &mut EncVec,
) -> Result<(), EncodeError> {
    p.encode(e)
}

pub fn count_ring(p: &VecDeque<([u8; 20], u64)>, e: &mut EncSize) -> Result<(), EncodeError> {
    p.encode(e)
}
pub fn count_tree(p: &BTreeMap<[u8; 20], u64>, e: &mut EncSize) -> Result<(), EncodeError> {
    p.encode(e)
}
pub fn count_set(p: &BTreeSet<[u8; 20]>, e: &mut EncSize) -> Result<(), EncodeError> {
    p.encode(e)
}
pub enum Values {
    Ring(VecDeque<([u8; 20], u64)>),
    Tree(BTreeMap<[u8; 20], u64>),
}
impl Encode for Values {
    #[inline(always)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        match self {
            Self::Ring(r) => r.encode(e),
            Self::Tree(t) => t.encode(e),
        }
    }
}
#[repr(C)]
pub struct Pair {
    pub map: Values,
    pub set: BTreeSet<[u8; 20]>,
}
impl Encode for Pair {
    #[inline(always)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        self.map.encode(e)?;
        self.set.encode(e)?;
        Ok(())
    }
}
#[repr(C)]
pub struct SnapshotInner {
    pub optional_set: Option<BTreeSet<[u8; 20]>>,
    pub optional_pair: Option<Pair>,
}
#[inline(always)]
fn enc_optional_set_inline<E: Encoder>(
    v: &Option<BTreeSet<[u8; 20]>>,
    e: &mut E,
) -> Result<(), EncodeError> {
    if let Some(t) = v {
        e.writer().write(&[1])?;
        t.encode(e)?;
    } else {
        e.writer().write(&[0])?;
    }
    Ok(())
}
impl Encode for SnapshotInner {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        self.optional_pair.encode(e)?;
        enc_optional_set_inline(&self.optional_set, e)?;
        Ok(())
    }
}
#[repr(C)]
pub struct Snapshot {
    pub inner: SnapshotInner,
    pub map: Values,
}
impl Encode for Snapshot {
    #[inline(always)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        self.inner.encode(e)?;
        self.map.encode(e)?;
        Ok(())
    }
}
#[inline(always)]
fn count_inner<E: Encoder>(s: &SnapshotInner, e: &mut E) -> Result<(), EncodeError> {
    s.optional_pair.encode(e)?;
    enc_optional_set_inline(&s.optional_set, e)?;
    Ok(())
}
#[inline(never)]
pub fn count_snapshot<E: Encoder>(s: &Snapshot, e: &mut E) -> Result<(), EncodeError> {
    count_inner(&s.inner, e)?;
    s.map.encode(e)?;
    Ok(())
}

pub trait CountEncoder: Encoder {
    fn count_item(&mut self, s: &Snapshot) -> Result<(), EncodeError>;
}
impl CountEncoder for EncSize {
    #[inline(always)]
    fn count_item(&mut self, s: &Snapshot) -> Result<(), EncodeError> {
        count_snapshot(s, self)?;
        Ok(())
    }
}
impl Status {
    #[inline(never)]
    pub fn count_status<E: CountEncoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        self.a.encode(e)?;
        self.w.encode(e)?;
        e.enc_variant_u32(&self.k)?;
        self.pair.encode(e)?;
        if let Some(s) = &self.snapshot {
            e.writer().write(&[1])?;
            e.count_item(s)?;
        } else {
            e.writer().write(&[0])?;
        }
        Ok(())
    }
}
pub fn count(p: &Status, e: &mut EncSize) -> Result<(), EncodeError> {
    p.count_status(e)
}

pub fn primitive_vec(e: &mut EncVec, a: &[u8; 20], n: &u32) -> Result<(), EncodeError> {
    address(a, e)?;
    word32(n, e)
}
pub fn primitive_size(e: &mut EncSize, a: &[u8; 20], n: &u32) -> Result<(), EncodeError> {
    address(a, e)?;
    word32(n, e)
}

// Exercise the zero-sized and >1024-byte element cases in RawVec's shared
// reserve helper. These are comparison roots, never wire types.
pub fn reserve_empty(values: &mut Vec<()>, n: usize) {
    values.reserve(n);
}
pub fn reserve_large(values: &mut Vec<[u8; 1025]>, n: usize) {
    values.reserve(n);
}

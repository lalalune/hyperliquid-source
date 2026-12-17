#![forbid(unsafe_code)]

use bincode_fork::{
    ByteArr, ByteVec, Configuration, Encode, EncodeError, Encoder, EncoderImpl, SizeWriter,
    VecBeFlag, Writer, varint_encode_u64_be,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

macro_rules! impl_opaque_encode {
    ($ty:ty, $tag:expr) => {
        impl Encode for $ty {
            #[inline(never)]
            fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
                static COUNTER: AtomicUsize = AtomicUsize::new($tag);
                let addr = core::hint::black_box(self) as *const Self as usize;
                if COUNTER.fetch_add(addr.wrapping_add($tag), Ordering::SeqCst) == usize::MAX {
                    return Err(EncodeError::UnexpectedEnd);
                }
                encoder.writer().write(&[($tag as u8)])
            }
        }
    };
}

// =========================================================================
// 1. 0x2702730 (205 B): <TwoNiches32 as Encode>::encode::<SizeEnc>
// =========================================================================
#[repr(C)]
pub struct Payload24A(pub [u64; 3]);
#[repr(C)]
pub struct Payload24B(pub [u64; 3]);
#[repr(C)]
pub struct VecWrapA {
    pub v: Vec<u8>,
    pub extra: u64,
}
#[repr(C)]
pub struct VecWrapB {
    pub v: Vec<u8>,
    pub extra: u64,
}

impl_opaque_encode!(Payload24A, 1);
impl_opaque_encode!(VecWrapA, 2);
impl_opaque_encode!(Payload24B, 3);
impl_opaque_encode!(VecWrapB, 4);

// Vec<u8> has Cap niche (0x8000_0000_0000_0000) at +0x0; Other puts its 24-byte
// payload at +0x8 with tag = 0x8000_0000_0000_0000 at +0x0 (total 32 B).
pub enum Niche32A {
    VecVar(VecWrapA),
    Other(Payload24A),
}
impl Encode for Niche32A {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        match self {
            Niche32A::VecVar(v) => {
                v.encode(encoder)?;
                Ok(())
            }
            Niche32A::Other(o) => {
                o.encode(encoder)?;
                Ok(())
            }
        }
    }
}

pub enum Niche32B {
    Other(Payload24B),
    VecVar(VecWrapB),
}
impl Encode for Niche32B {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        match self {
            Niche32B::VecVar(v) => {
                v.encode(encoder)?;
                Ok(())
            }
            Niche32B::Other(o) => {
                o.encode(encoder)?;
                Ok(())
            }
        }
    }
}

#[repr(C)]
pub struct TwoNiches32 {
    pub a: Niche32A,
    pub b: Niche32B,
    pub arr32: ByteArr<32>,
}

impl Encode for TwoNiches32 {
    #[inline(never)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.arr32.encode(encoder)?;
        match &self.a {
            Niche32A::VecVar(v) => v.encode(encoder)?,
            Niche32A::Other(o) => o.encode(encoder)?,
        }
        match &self.b {
            Niche32B::Other(o) => o.encode(encoder)?,
            Niche32B::VecVar(v) => v.encode(encoder)?,
        }
        Ok(())
    }
}

// =========================================================================
// 2 & 3 & 4. 0x5b56f70 (282 B), 0x4fb6130 (245 B), 0x4fb64c0 (289 B)
// =========================================================================
type SizeEnc = EncoderImpl<SizeWriter, Configuration>;

#[repr(C)]
pub struct Hash32(pub [u64; 4]);
impl_opaque_encode!(Hash32, 5);

#[repr(C)]
pub struct Elem40 {
    pub head: Hash32,
    pub data: Arc<ByteVec>,
}
impl Encode for Elem40 {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.head.encode(encoder)?;
        self.data.encode(encoder)?;
        Ok(())
    }
}

// Wrapper whose Encode delegates to Vec<Elem40>::encode as a non-inlined call
// so 0x4fb6130 and 0x4fb64c0 call sibling 0x5b56f70 cleanly.
#[repr(transparent)]
pub struct TxVec(pub Vec<Elem40>);
impl Encode for TxVec {
    #[inline(never)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.0.encode(encoder)
    }
}

#[repr(C)]
pub struct Header376(pub [u64; 47]);
impl_opaque_encode!(Header376, 6);

// Stride 0x1b0 (432 B): header@0x000 (0x178 B), txs@0x178 (0x18 B), tail@0x190 (0x20 B)
#[repr(C)]
pub struct Elem432 {
    pub header: Header376,
    pub txs: TxVec,
    pub tail: Hash32,
}
impl Encode for Elem432 {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.tail.encode(encoder)?;
        self.header.encode(encoder)?;
        self.txs.encode(encoder)?;
        Ok(())
    }
}

// 0x4fb64c0 (289 B): (&MainObj, &SecondObj)
// MainObj: pad 0x10, first Header376 at +0x10 (0x178 B -> ends 0x188),
// opt: Option<OptInner> at +0x188 where OptInner has Vec<u8> niche at +0x0 (so Some/None
// uses `cmp 0x188(%r12), %rax; jno`) and extra field at +0x178 (total +0x300 from MainObj)!
#[repr(C)]
pub struct Header376Niche {
    pub v: Vec<u8>,       // 0x18 B (niche at +0x0!)
    pub rest: [u64; 44],  // 0x160 B -> total 0x178 B
}
impl_opaque_encode!(Header376Niche, 7);

#[repr(C)]
pub struct ExtraOpt(pub [u64; 4]);
impl_opaque_encode!(ExtraOpt, 8);

#[repr(C)]
pub struct OptInner {
    pub first: Header376Niche, // +0x000..+0x178 (relative to MainObj: +0x188..+0x300)
    pub second: ExtraOpt,      // +0x178 (relative to MainObj: +0x300)
}
impl Encode for OptInner {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.first.encode(encoder)?;
        self.second.encode(encoder)?;
        Ok(())
    }
}

#[repr(C)]
pub struct MainObj {
    pub pad: [u64; 2],         // +0x000..+0x010
    pub first: Header376,      // +0x010..+0x188
    pub opt: Option<OptInner>, // +0x188..
}
impl Encode for MainObj {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.first.encode(encoder)?;
        self.opt.encode(encoder)?;
        Ok(())
    }
}

#[repr(C)]
pub struct SecondObj {
    pub pad: [u64; 2], // +0x000..+0x010
    pub txs: TxVec,    // +0x010
}
impl Encode for SecondObj {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.txs.encode(encoder)
    }
}

// =========================================================================
// 5. 0x5b56ac0 (289 B): <Vec<Elem64> as Encode>::encode::<SizeEnc>
// =========================================================================
#[repr(C)]
pub struct MidOther24(pub [u64; 3]);
#[repr(C)]
pub struct MidVecWrap {
    pub v: Vec<u8>,
    pub extra: u64,
}
#[repr(C)]
pub struct Tail24(pub [u64; 3]);

impl_opaque_encode!(MidOther24, 9);
impl_opaque_encode!(MidVecWrap, 10);
impl_opaque_encode!(Tail24, 11);

pub enum MidNiche32 {
    VecVar(MidVecWrap),
    Other(MidOther24),
}
impl Encode for MidNiche32 {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        match self {
            MidNiche32::VecVar(v) => {
                v.encode(encoder)?;
                Ok(())
            }
            MidNiche32::Other(o) => {
                o.encode(encoder)?;
                Ok(())
            }
        }
    }
}

#[repr(C)]
pub struct Elem64 {
    pub key: usize,
    pub mid: MidNiche32,
    pub tail: Tail24,
}
impl Encode for Elem64 {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.key.encode(encoder)?;
        match &self.mid {
            MidNiche32::VecVar(v) => v.encode(encoder)?,
            MidNiche32::Other(o) => o.encode(encoder)?,
        }
        self.tail.encode(encoder)?;
        Ok(())
    }
}

// =========================================================================
// 6 & 7. 0x232d750 & 0x5b57090 (2 x 347 B): <Vec<WireSig> as Encode>::encode
// =========================================================================
#[repr(C)]
pub struct U256(pub [u64; 4]);
impl_opaque_encode!(U256, 12);

#[repr(C)]
pub struct WireSig {
    pub r: U256,
    pub s: U256,
    pub v: u8,
    pub _pad: [u8; 7],
}

#[repr(C)]
pub struct WireSigRef<'a> {
    pub r: U256,
    pub s: U256,
    pub v: &'a u8,
}
impl Encode for WireSigRef<'_> {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.r.encode(encoder)?;
        self.s.encode(encoder)?;
        self.v.encode(encoder)?;
        Ok(())
    }
}

impl Encode for WireSig {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        let tmp = WireSigRef {
            r: U256(self.r.0),
            s: U256(self.s.0),
            v: &self.v,
        };
        tmp.encode(encoder)
    }
}

#[inline(never)]
fn keep<T>(f: T) {
    core::hint::black_box(f);
}

fn main() {
    let mut w = SizeWriter::new();
    let _ = core::hint::black_box(varint_encode_u64_be(
        core::hint::black_box(&mut w),
        core::hint::black_box(true),
        core::hint::black_box(1),
    ));

    // 1. 0x2702730 (205 B)
    keep(<TwoNiches32 as Encode>::encode::<SizeEnc> as fn(&TwoNiches32, &mut SizeEnc) -> Result<(), EncodeError>);
    // 2. 0x4fb6130 (245 B)
    keep(<[Elem432] as Encode>::encode::<SizeEnc> as fn(&[Elem432], &mut SizeEnc) -> Result<(), EncodeError>);
    // 3. 0x5b56f70 (282 B)
    keep(<Vec<Elem40> as Encode>::encode::<SizeEnc> as fn(&Vec<Elem40>, &mut SizeEnc) -> Result<(), EncodeError>);
    // 4. 0x4fb64c0 (289 B)
    let f4: fn(&(&'static MainObj, &'static SecondObj), &mut SizeEnc) -> Result<(), EncodeError> =
        <(&'static MainObj, &'static SecondObj) as Encode>::encode;
    keep(f4);
    // 5. 0x5b56ac0 (289 B)
    keep(<Vec<Elem64> as Encode>::encode::<SizeEnc> as fn(&Vec<Elem64>, &mut SizeEnc) -> Result<(), EncodeError>);
    // 6. 0x232d750 (347 B)
    keep(<VecBeFlag<WireSig> as Encode>::encode::<SizeEnc> as fn(&VecBeFlag<WireSig>, &mut SizeEnc) -> Result<(), EncodeError>);
    // 7. 0x5b57090 (347 B)
    keep(<Vec<WireSig> as Encode>::encode::<SizeEnc> as fn(&Vec<WireSig>, &mut SizeEnc) -> Result<(), EncodeError>);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_writer_and_varint_boundaries() {
        let mut enc = EncoderImpl::new(SizeWriter::new(), Configuration::default());
        0usize.encode(&mut enc).unwrap();
        250usize.encode(&mut enc).unwrap();
        251usize.encode(&mut enc).unwrap();
        65535usize.encode(&mut enc).unwrap();
        65536usize.encode(&mut enc).unwrap();
        (u32::MAX as usize).encode(&mut enc).unwrap();
        ((u32::MAX as usize) + 1).encode(&mut enc).unwrap();
        // 1 + 1 + 3 + 3 + 5 + 5 + 9 = 27
        assert_eq!(enc.writer.bytes_written, 27);
    }

    #[test]
    #[should_panic]
    fn size_writer_overflow_panics_like_node115() {
        let mut w = SizeWriter {
            bytes_written: usize::MAX - 31,
        };
        let _ = w.write(&[0u8; 32]);
    }

    #[test]
    fn all_seven_encoders_execute_and_account_bytes() {
        // 1. TwoNiches32
        let tn = TwoNiches32 {
            a: Niche32A::Other(Payload24A([1, 2, 3])),
            b: Niche32B::VecVar(VecWrapB { v: vec![9, 8], extra: 0 }),
            arr32: ByteArr([0xaa; 32]),
        };
        let mut enc = EncoderImpl::new(SizeWriter::new(), Configuration::default());
        tn.encode(&mut enc).unwrap();
        assert_eq!(enc.writer.bytes_written, 32 + 1 + 1);

        // 2 & 3. Vec<Elem40> and [Elem432]
        let e40 = Elem40 {
            head: Hash32([1; 4]),
            data: Arc::new(ByteVec(vec![1, 2, 3, 4, 5])),
        };
        let mut enc2 = EncoderImpl::new(SizeWriter::new(), Configuration::default());
        vec![e40].encode(&mut enc2).unwrap();
        // len(1)=1 + head(1) + len(5)=1 + bytes(5) = 8
        assert_eq!(enc2.writer.bytes_written, 8);

        let e432 = Elem432 {
            header: Header376([0; 47]),
            txs: TxVec(vec![]),
            tail: Hash32([0; 4]),
        };
        let mut enc3 = EncoderImpl::new(SizeWriter::new(), Configuration::default());
        [e432].as_slice().encode(&mut enc3).unwrap();
        // slice len(1)=1 + tail(1) + header(1) + empty txvec len(1)=1 -> 4
        assert_eq!(enc3.writer.bytes_written, 4);

        // 4. (&MainObj, &SecondObj) with None and Some
        let m_none = MainObj {
            pad: [0; 2],
            first: Header376([0; 47]),
            opt: None,
        };
        let s_obj = SecondObj {
            pad: [0; 2],
            txs: TxVec(vec![]),
        };
        let mut enc4 = EncoderImpl::new(SizeWriter::new(), Configuration::default());
        (&m_none, &s_obj).encode(&mut enc4).unwrap();
        // first(1) + None(1) + empty txvec(1) = 3
        assert_eq!(enc4.writer.bytes_written, 3);

        let m_some = MainObj {
            pad: [0; 2],
            first: Header376([0; 47]),
            opt: Some(OptInner {
                first: Header376Niche {
                    v: vec![1],
                    rest: [0; 44],
                },
                second: ExtraOpt([0; 4]),
            }),
        };
        let mut enc4b = EncoderImpl::new(SizeWriter::new(), Configuration::default());
        (&m_some, &s_obj).encode(&mut enc4b).unwrap();
        // first(1) + Some tag(1) + opt.first(1) + opt.second(1) + empty txvec(1) = 5
        assert_eq!(enc4b.writer.bytes_written, 5);

        // 5. Vec<Elem64>
        let e64 = Elem64 {
            key: 7,
            mid: MidNiche32::Other(MidOther24([0; 3])),
            tail: Tail24([0; 3]),
        };
        let mut enc5 = EncoderImpl::new(SizeWriter::new(), Configuration::default());
        vec![e64].encode(&mut enc5).unwrap();
        // len(1)=1 + key(1) + mid(1) + tail(1) = 4
        assert_eq!(enc5.writer.bytes_written, 4);

        // 6 & 7. Vec<WireSig> and VecBeFlag<WireSig>
        let sig = WireSig {
            r: U256([1; 4]),
            s: U256([2; 4]),
            v: 27,
            _pad: [0; 7],
        };
        let mut enc6 = EncoderImpl::new(SizeWriter::new(), Configuration::default());
        vec![sig].encode(&mut enc6).unwrap();
        // len(1)=1 + r(1) + s(1) + v(1) = 4
        assert_eq!(enc6.writer.bytes_written, 4);

        let sig2 = WireSig {
            r: U256([3; 4]),
            s: U256([4; 4]),
            v: 28,
            _pad: [0; 7],
        };
        let mut enc7 = EncoderImpl::new(SizeWriter::new(), Configuration::default());
        VecBeFlag(vec![sig2]).encode(&mut enc7).unwrap();
        assert_eq!(enc7.writer.bytes_written, 4);
    }

    #[test]
    fn exact_struct_layouts_match_node115() {
        assert_eq!(core::mem::size_of::<Niche32A>(), 32);
        assert_eq!(core::mem::size_of::<Niche32B>(), 32);
        assert_eq!(core::mem::size_of::<Elem40>(), 0x28);
        assert_eq!(core::mem::size_of::<Elem432>(), 0x1b0);
        assert_eq!(core::mem::size_of::<Elem64>(), 0x40);
        assert_eq!(core::mem::size_of::<WireSig>(), 0x48);
        assert_eq!(core::mem::size_of::<WireSigRef<'_>>(), 0x48);
        assert_eq!(core::mem::offset_of!(Elem432, txs), 0x178);
        assert_eq!(core::mem::offset_of!(Elem432, tail), 0x190);
        assert_eq!(core::mem::offset_of!(MainObj, first), 0x10);
        assert_eq!(core::mem::offset_of!(MainObj, opt), 0x188);
        assert_eq!(core::mem::offset_of!(OptInner, second), 0x178);
        assert_eq!(core::mem::offset_of!(SecondObj, txs), 0x10);
    }
}

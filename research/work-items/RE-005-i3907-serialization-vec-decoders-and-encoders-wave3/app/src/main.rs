#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use core::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use bincode_fork::{
    Configuration, Decode, DecodeError, DecoderImpl, Elem40WithArc, Encode, EncodeError,
    Encoder, EncoderImpl, SizeWriter, SliceReader, Writer, varint_encode_usize, decode_vec_with, encode_to_vec_sized, keep_arc_drop_slow_external,
    keep_rawvec_reserve, keep_vec_arc_grow_one, keep_vec_e40_grow_one,
};

type SizeEnc = EncoderImpl<SizeWriter, Configuration>;
type Dec<'a> = DecoderImpl<SliceReader<'a>, Configuration>;

macro_rules! impl_opaque_encode {
    ($ty:ident, $sz:expr, $ctr:ident) => {
        static $ctr: AtomicUsize = AtomicUsize::new(0);
        #[repr(C)]
        struct $ty([u64; $sz]);
        impl Encode for $ty {
            #[inline(never)]
            fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
                let s = black_box(self);
                let c = $ctr.fetch_add(s.0[0] as usize, Ordering::Relaxed);
                if c == 1 {
                    panic!("opaque encode fault");
                }
                if c == usize::MAX {
                    return Err(EncodeError::UnexpectedEnd);
                }
                black_box(encoder);
                Ok(())
            }
        }
    };
}

impl_opaque_encode!(QcObj, 16, C_QC);
impl_opaque_encode!(TxVec, 3, C_TXVEC);

#[repr(C)]
struct Header376Niche {
    v: Vec<u8>,
    rest: [u64; 44],
}

static C_HDRN: AtomicUsize = AtomicUsize::new(0);

impl Encode for Header376Niche {
    #[inline(never)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        let s = black_box(self);
        let c = C_HDRN.fetch_add(s.v.len(), Ordering::Relaxed);
        if c == 1 {
            panic!("header encode fault");
        }
        if c == usize::MAX {
            return Err(EncodeError::UnexpectedEnd);
        }
        black_box(encoder);
        Ok(())
    }
}

#[repr(C)]
struct ExtraObj {
    h: Header376Niche,
    qc: QcObj,
}

impl Encode for ExtraObj {
    #[inline(always)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.h.encode(encoder)?;
        self.qc.encode(encoder)?;
        Ok(())
    }
}

#[repr(C)]
struct MainBox {
    header: Header376Niche,
    opt: Option<ExtraObj>,
}

impl Encode for MainBox {
    #[inline(always)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.header.encode(encoder)?;
        self.opt.encode(encoder)?;
        Ok(())
    }
}

struct BytesArc(Arc<Vec<u8>>);

impl Encode for BytesArc {
    #[inline(always)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        let slice: &[u8] = &self.0;
        varint_encode_usize(encoder.writer(), slice.len())?;
        encoder.writer().write(slice)?;
        Ok(())
    }
}

struct ArcMainAndTxs {
    main: Arc<MainBox>,
    txs: Option<Arc<TxVec>>,
}

impl Encode for ArcMainAndTxs {
    #[inline(always)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.main.encode(encoder)?;
        self.txs.encode(encoder)?;
        Ok(())
    }
}

#[allow(dead_code)]

#[allow(dead_code)]
struct VariantTag(u32);
impl Encode for VariantTag {
    #[inline(never)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        if encoder.config().limit == Some(self.0 as usize) {
            return Err(EncodeError::UnexpectedEnd);
        }
        Ok(())
    }
}

enum EnumTwoArcs {
    A(ArcMainAndTxs),
    B(BytesArc),
}

impl Encode for EnumTwoArcs {
    #[inline(always)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        match self {
            EnumTwoArcs::A(a) => {
                VariantTag(0).encode(encoder)?;
                a.encode(encoder)?;
                Ok(())
            }
            EnumTwoArcs::B(b) => {
                VariantTag(1).encode(encoder)?;
                b.encode(encoder)?;
                Ok(())
            }
        }
    }
}



#[repr(C)]
struct Pair40 {
    h: [u8; 32],
    n: u64,
}
impl Encode for Pair40 {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.n.encode(encoder)?;
        self.h.encode(encoder)?;
        Ok(())
    }
}

#[inline(never)]
fn app_keep_reserve(v: &mut Vec<u32>, n: usize) { v.reserve(black_box(n)); }
#[inline(never)]
fn dec_row_from(d: &mut Dec<'static>) -> Result<(Box<[u8]>, Box<[u8]>), DecodeError> {
    let a: Box<[u8]> = Box::from(bincode_fork::decode_vec_with(d, u8::decode::<Dec<'static>>)?);
    let b: Box<[u8]> = Box::from(bincode_fork::decode_vec_with(d, u8::decode::<Dec<'static>>)?);
    Ok((a, b))
}
#[inline(never)]
fn dec_row(d: &mut Dec<'static>) -> Result<(Box<[u8]>, Box<[u8]>), DecodeError> {
    let a = <Box<[u8]> as Decode>::decode(d)?;
    let b = <Box<[u8]> as Decode>::decode(d)?;
    Ok((a, b))
}
fn main() {
    black_box(<VariantTag as Encode>::encode::<SizeEnc> as fn(&VariantTag, &mut SizeEnc) -> Result<(), EncodeError>);
    black_box(<&'static EnumTwoArcs as Encode>::encode::<SizeEnc> as fn(&&'static EnumTwoArcs, &mut SizeEnc) -> Result<(), EncodeError>);
    black_box(dec_row_from as fn(&mut Dec<'static>) -> Result<(Box<[u8]>, Box<[u8]>), DecodeError>);
    black_box(dec_row as fn(&mut Dec<'static>) -> Result<(Box<[u8]>, Box<[u8]>), DecodeError>);
    black_box(app_keep_reserve as fn(&mut Vec<u32>, usize));
    black_box(keep_arc_drop_slow_external as fn(Arc<Box<dyn Send + Sync>>));
    black_box(keep_vec_arc_grow_one as fn(&mut Vec<Arc<Box<dyn Send + Sync>>>, Arc<Box<dyn Send + Sync>>));
    black_box(keep_vec_e40_grow_one as fn(&mut Vec<Elem40WithArc>, Elem40WithArc));
    black_box(keep_rawvec_reserve as fn(&mut Vec<u32>, usize));
    black_box(<(Box<[u8]>, Box<[u8]>) as Decode>::decode::<Dec<'static>> as fn(&mut Dec<'static>) -> Result<(Box<[u8]>, Box<[u8]>), DecodeError>);
    black_box(encode_to_vec_sized::<Pair40> as fn(&Pair40, Configuration) -> Result<Vec<u8>, EncodeError>);
    black_box(<Vec<Elem40WithArc> as Decode>::decode::<Dec<'static>> as fn(&mut Dec<'static>) -> Result<Vec<Elem40WithArc>, DecodeError>);
    black_box(decode_vec_with::<Elem40WithArc, Dec<'static>> as fn(&mut Dec<'static>, fn(&mut Dec<'static>) -> Result<Elem40WithArc, DecodeError>) -> Result<Vec<Elem40WithArc>, DecodeError>);
    black_box(decode_vec_with::<Arc<Box<dyn Send + Sync>>, Dec<'static>> as fn(&mut Dec<'static>, fn(&mut Dec<'static>) -> Result<Arc<Box<dyn Send + Sync>>, DecodeError>) -> Result<Vec<Arc<Box<dyn Send + Sync>>>, DecodeError>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use bincode_fork::Decoder;

    #[test]
    fn test_encode_to_vec_sized_pair40_exact_wire() {
        let p = Pair40 {
            h: [0xAB; 32],
            n: 300,
        };
        let out = encode_to_vec_sized(&p, Configuration::default()).expect("encode ok");
        assert_eq!(out.len(), 3 + 32);
        assert_eq!(&out[0..3], &[251, 44, 1]);
        assert_eq!(&out[3..35], &[0xAB; 32]);
    }

    #[test]
    fn test_enum_two_arcs_size_writer() {
        let b = EnumTwoArcs::B(BytesArc(Arc::new(vec![7u8; 300])));
        let mut enc = EncoderImpl::new(SizeWriter::default(), Configuration::default());
        (&b).encode(&mut enc).expect("size encode B");
        // varint(300) = 3 bytes + 300 bytes payload (u32 stub writes 0 in SizeWriter)
        assert_eq!(enc.into_writer().bytes_written, 303);

        let a = EnumTwoArcs::A(ArcMainAndTxs {
            main: Arc::new(MainBox {
                header: Header376Niche {
                    v: vec![],
                    rest: [0; 44],
                },
                opt: None,
            }),
            txs: None,
        });
        let mut enc_a = EncoderImpl::new(SizeWriter::default(), Configuration::default());
        (&a).encode(&mut enc_a).expect("size encode A");
        // Two Option::None tags = 2 bytes
        assert_eq!(enc_a.into_writer().bytes_written, 2);
    }

    #[test]
    fn test_decode_vec_with_arc_success_and_limit() {
        fn dec_arc(d: &mut Dec<'_>) -> Result<Arc<Box<dyn Send + Sync>>, DecodeError> {
            let mut b = [0u8; 1];
            d.claim_bytes_read(1)?;
            bincode_fork::Reader::read(d.reader(), &mut b)?;
            Ok(Arc::new(Box::new(b[0])))
        }
        let mut buf = Vec::new();
        buf.extend_from_slice(&2u64.to_le_bytes());
        buf.extend_from_slice(&[11, 22]);
        let mut dec = DecoderImpl {
            reader: SliceReader { slice: &buf },
            config: Configuration { limit: Some(64) },
            bytes_read: 0,
        };
        let v = decode_vec_with(&mut dec, dec_arc).expect("decode 2 arcs");
        assert_eq!(v.len(), 2);

        let mut dec_lim = DecoderImpl {
            reader: SliceReader { slice: &buf },
            config: Configuration { limit: Some(8) },
            bytes_read: 0,
        };
        assert!(matches!(
            decode_vec_with(&mut dec_lim, dec_arc),
            Err(DecodeError::LimitExceeded)
        ));
    }

    #[test]
    fn test_decode_vec_with_elem40_success_and_error_drop() {
        fn dec_e40(d: &mut Dec<'_>) -> Result<Elem40WithArc, DecodeError> {
            let mut b = [0u8; 1];
            d.claim_bytes_read(1)?;
            bincode_fork::Reader::read(d.reader(), &mut b)?;
            Ok(Elem40WithArc {
                data: [b[0] as u64; 4],
                arc: Arc::new(Box::new(b[0])),
            })
        }
        let mut buf = Vec::new();
        buf.extend_from_slice(&2u64.to_le_bytes());
        buf.extend_from_slice(&[5]); // truncated on 2nd element -> drops 1st element cleanly!
        let mut dec = DecoderImpl {
            reader: SliceReader { slice: &buf },
            config: Configuration { limit: Some(256) },
            bytes_read: 0,
        };
        assert!(matches!(
            decode_vec_with(&mut dec, dec_e40),
            Err(DecodeError::UnexpectedEnd { additional: 1 })
        ));
    }
}

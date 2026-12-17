#![forbid(unsafe_code)]

use core::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tikv_jemallocator::Jemalloc;

use bincode_fork::{
    keep_arc_drop_slow_external, varint_encode_usize, Configuration, DecodeError, Encode,
    EncodeError, Encoder, EncoderImpl, SizeWriter, Writer,
};

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

type SizeEnc = EncoderImpl<SizeWriter, Configuration>;

static C_HEAD: AtomicUsize = AtomicUsize::new(0);

// 1. Target 0x2aa0ec0 (256 B): drop_in_place::<Struct2aa>
#[repr(C)]
pub struct Elem40 {
    pub a: [u64; 4],
    pub b: Arc<Box<dyn Send + Sync>>,
}

#[repr(C)]
pub struct Struct2aa {
    pub pad: [u64; 2],
    pub v: Vec<Elem40>,
}

// 2. Target 0x5968840 (320 B): <Struct2064 as Decode>::decode
// 3. Target 0x4e05c10 (456 B): <Box<[Struct2064; 3]> as Decode>::decode
pub struct Decoder {
    pub data: [u64; 4],
}

#[inline(never)]
pub fn dec_u64(d: &mut Decoder) -> Result<u64, DecodeError> {
    let x = black_box(d).data[0];
    if x == 0 {
        Err(DecodeError::LimitExceeded)
    } else {
        Ok(x)
    }
}

#[inline(never)]
pub fn dec_buf2048(d: &mut Decoder) -> Result<[u8; 2048], DecodeError> {
    let x = black_box(d).data[1];
    if x == 0 {
        Err(DecodeError::LimitExceeded)
    } else {
        Ok([x as u8; 2048])
    }
}

pub struct BufWrap(pub [u8; 2048]);
impl BufWrap {
    #[inline(always)]
    fn decode(d: &mut Decoder) -> Result<Self, DecodeError> {
        Ok(Self(dec_buf2048(d)?))
    }
}

pub struct Struct2064 {
    pub buf: BufWrap,
    pub a: u64,
    pub b: u64,
}

#[inline(never)]
pub fn decode_struct2064(d: &mut Decoder) -> Result<Struct2064, DecodeError> {
    let a = dec_u64(d)?;
    let b = dec_u64(d)?;
    let buf = BufWrap::decode(d)?;
    Ok(Struct2064 { buf, a, b })
}

#[inline(always)]
fn decode_arr3_inline(d: &mut Decoder) -> Result<[Struct2064; 3], DecodeError> {
    Ok([
        decode_struct2064(d)?,
        decode_struct2064(d)?,
        decode_struct2064(d)?,
    ])
}

#[inline(never)]
pub fn decode_box_arr3_struct2064(d: &mut Decoder) -> Result<Box<[Struct2064; 3]>, DecodeError> {
    Ok(Box::new(decode_arr3_inline(d)?))
}

// 4. Target 0x5b57470 (429 B): <Vec<BlockAndArcs400> as Encode>::encode::<SizeWriter>
pub struct Head376(pub [u64; 47]);
impl Encode for Head376 {
    #[inline(never)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        let c = C_HEAD.fetch_add(self.0[0] as usize, Ordering::Relaxed);
        if c == usize::MAX {
            return Err(EncodeError::LimitExceeded);
        }
        black_box((self, encoder));
        Ok(())
    }
}

pub struct BytesArc(pub Arc<Vec<u8>>);
impl Encode for BytesArc {
    #[inline]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        let slice: &[u8] = &self.0;
        varint_encode_usize(encoder.writer(), slice.len())?;
        encoder.writer().write(slice)?;
        Ok(())
    }
}

#[repr(C)]
pub struct BlockAndArcs400 {
    pub head: Head376,
    pub arcs: Vec<BytesArc>,
}

impl Encode for BlockAndArcs400 {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.head.encode(encoder)?;
        self.arcs.encode(encoder)?;
        Ok(())
    }
}

fn main() {
    keep_arc_drop_slow_external(Arc::new(Box::new(1u64)));
    let a1: Box<dyn core::any::Any> = Box::new(Struct2aa {
        pad: [0; 2],
        v: Vec::new(),
    });
    black_box(a1);
    black_box(decode_struct2064 as fn(&mut Decoder) -> Result<Struct2064, DecodeError>);
    black_box(
        decode_box_arr3_struct2064 as fn(&mut Decoder) -> Result<Box<[Struct2064; 3]>, DecodeError>,
    );
    black_box(
        <Vec<BlockAndArcs400> as Encode>::encode::<SizeEnc>
            as fn(&Vec<BlockAndArcs400>, &mut SizeEnc) -> Result<(), EncodeError>,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn struct2aa_drops_cleanly_with_shared_and_unique_arcs() {
        let shared: Arc<Box<dyn Send + Sync>> = Arc::new(Box::new(42u64));
        let s = Struct2aa {
            pad: [1, 2],
            v: vec![
                Elem40 {
                    a: [0; 4],
                    b: Arc::clone(&shared),
                },
                Elem40 {
                    a: [1; 4],
                    b: Arc::new(Box::new(99u64)),
                },
            ],
        };
        assert_eq!(Arc::strong_count(&shared), 2);
        drop(s);
        assert_eq!(Arc::strong_count(&shared), 1);
    }

    #[test]
    fn decode_struct2064_and_box_arr3_ok_and_error_paths() {
        let mut ok_dec = Decoder { data: [7, 0x5A, 0, 0] };
        let one = decode_struct2064(&mut ok_dec).expect("valid Struct2064");
        assert_eq!(one.a, 7);
        assert_eq!(one.b, 7);
        assert_eq!(one.buf.0[0], 0x5A);
        assert_eq!(one.buf.0[2047], 0x5A);

        let boxed = decode_box_arr3_struct2064(&mut ok_dec).expect("valid Box<[Struct2064; 3]>");
        assert_eq!(boxed.len(), 3);
        assert_eq!(boxed[2].buf.0[1024], 0x5A);

        let mut err_u64 = Decoder { data: [0, 1, 0, 0] };
        assert!(matches!(decode_struct2064(&mut err_u64), Err(DecodeError::LimitExceeded)));
        assert!(matches!(
            decode_box_arr3_struct2064(&mut err_u64),
            Err(DecodeError::LimitExceeded)
        ));

        let mut err_buf = Decoder { data: [7, 0, 0, 0] };
        assert!(matches!(decode_struct2064(&mut err_buf), Err(DecodeError::LimitExceeded)));
    }

    #[test]
    fn encode_vec_block_and_arcs400_counts_exact_bytes() {
        let mut enc = EncoderImpl::new(SizeWriter::new(), Configuration::default());
        let items = vec![BlockAndArcs400 {
            head: Head376([0; 47]),
            arcs: vec![
                BytesArc(Arc::new(vec![1u8; 5])),
                BytesArc(Arc::new(vec![2u8; 300])),
            ],
        }];
        items.encode(&mut enc).expect("encode Vec<BlockAndArcs400>");
        // vec len 1 (1B) + arcs len 2 (1B) + arc0 len 5 (1B) + 5B + arc1 len 300 (3B) + 300B = 311B
        assert_eq!(enc.writer.bytes_written, 1 + 1 + 1 + 5 + 3 + 300);
    }

    #[test]
    fn encode_empty_vec_block_and_arcs400() {
        let mut enc = EncoderImpl::new(SizeWriter::new(), Configuration::default());
        let items: Vec<BlockAndArcs400> = Vec::new();
        items.encode(&mut enc).expect("encode empty");
        assert_eq!(enc.writer.bytes_written, 1);
    }
}

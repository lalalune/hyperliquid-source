use bincode_fork::*;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

type R = Result<(), EncodeError>;
type VecEnc = EncoderImpl<VecWriter, Configuration>;
type SizeEnc = EncoderImpl<SizeWriter, Configuration>;

/// Out-of-line varint writer without an endian argument, as the target calls it.
#[inline(never)]
pub fn varint<W: Writer>(w: &mut W, v: u64) -> R {
    varint_encode_u64(w, Endian::Little, v)
}

/// The length is evaluated before the writer address is taken.
#[inline(always)]
fn length<E: Encoder>(e: &mut E, n: usize) -> R {
    varint(e.writer(), n as u64)
}

/// Build device: other element sizes keep `RawVecInner` growth generic over size and alignment.
#[no_mangle]
#[inline(never)]
pub fn reserve_users(a: &mut Vec<u64>, b: &mut Vec<u32>, n: usize) {
    a.reserve(n);
    b.reserve(n + 1);
}

// Out-of-line callees. Only their calls and layouts matter; the bodies are stand-ins.
macro_rules! opaque {
    ($n:ident, $seed:expr) => {
        pub struct $n(pub [u64; 3]);
        impl Encode for $n {
            #[inline(never)]
            fn encode<E: Encoder>(&self, e: &mut E) -> R {
                black_box(&self.0);
                varint(e.writer(), black_box($seed))
            }
        }
    };
}
opaque!(FieldA, 1);
opaque!(FieldB, 2);

pub enum L1Map<T> {
    Small(VecDeque<T>),
    Large(BTreeMap<u64, T>),
}
#[inline(never)]
fn small<T, E: Encoder>(m: &VecDeque<T>, e: &mut E) -> R {
    black_box(m);
    varint(e.writer(), black_box(3))
}
#[inline(never)]
fn large<T, E: Encoder>(m: &BTreeMap<u64, T>, e: &mut E) -> R {
    black_box(m);
    varint(e.writer(), black_box(4))
}
impl<T> Encode for L1Map<T> {
    #[inline]
    fn encode<E: Encoder>(&self, e: &mut E) -> R {
        match self {
            L1Map::Small(m) => small(m, e),
            L1Map::Large(m) => large(m, e),
        }
    }
}

#[repr(C)]
pub struct Row {
    pub n: u64,
    pub map: L1Map<u8>,
    pub last: FieldA,
}
impl Encode for Row {
    #[inline]
    fn encode<E: Encoder>(&self, e: &mut E) -> R {
        varint(e.writer(), self.n)?;
        self.map.encode(e)?;
        self.last.encode(e)?;
        Ok(())
    }
}
#[inline(always)]
fn vec_row<E: Encoder>(v: &Vec<Row>, e: &mut E) -> R {
    length(e, v.len())?;
    for x in v.iter() {
        x.encode(e)?;
    }
    Ok(())
}

#[repr(C)]
pub struct MapPair {
    pub a: L1Map<u16>,
    pub b: L1Map<u32>,
    pub hash: [u8; 32],
}
#[inline(always)]
fn map_pair<E: Encoder>(x: &MapPair, e: &mut E) -> R {
    encode_u8_array::<32, E>(&x.hash, e)?;
    x.a.encode(e)?;
    x.b.encode(e)?;
    Ok(())
}

#[repr(C)]
pub struct Tail {
    pub a: FieldA,
    pub b: FieldB,
    pub n: u64,
    pub v: u8,
}
#[inline(always)]
fn tail<E: Encoder>(x: &Tail, e: &mut E) -> R {
    x.a.encode(e)?;
    x.b.encode(e)?;
    varint(e.writer(), x.n)?;
    e.writer().write(&[x.v])?;
    Ok(())
}

macro_rules! case {
    ($name:ident, $t:ty, $e:ty, $f:expr) => {
        #[no_mangle]
        #[inline(never)]
        pub fn $name(x: &$t, e: &mut $e) -> R {
            $f(x, e)
        }
    };
}
case!(vec_row_buffer, Vec<Row>, VecEnc, vec_row);
case!(map_pair_buffer, MapPair, VecEnc, map_pair);
case!(tail_buffer, Tail, VecEnc, tail);
// The same generic source for the byte counter, compared with already registered windows.
case!(vec_row_count, Vec<Row>, SizeEnc, vec_row);
case!(map_pair_count, MapPair, SizeEnc, map_pair);

// Negative controls.
case!(neg_vec_row_inline_body, Vec<Row>, VecEnc, |v: &Vec<Row>, e: &mut VecEnc| -> R {
    length(e, v.len())?;
    for x in v.iter() {
        varint(e.writer(), x.n)?;
        x.map.encode(e)?;
        x.last.encode(e)?;
    }
    Ok(())
});
case!(neg_map_pair_hash_last, MapPair, VecEnc, |x: &MapPair, e: &mut VecEnc| -> R {
    x.a.encode(e)?;
    x.b.encode(e)?;
    encode_u8_array::<32, _>(&x.hash, e)
});
case!(neg_tail_endian_argument, Tail, VecEnc, |x: &Tail, e: &mut VecEnc| -> R {
    x.a.encode(e)?;
    x.b.encode(e)?;
    varint_encode_u64(e.writer(), Endian::Little, x.n)?;
    e.writer().write(&[x.v])
});

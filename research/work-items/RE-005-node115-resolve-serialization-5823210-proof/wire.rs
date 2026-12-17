#![forbid(unsafe_code)]
use bincode_fork::*;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;
use std::sync::Arc;

pub mod m_types {
    use super::*;
    #[repr(C)]
    pub struct SigRef<'a> {
        pub r: [u64; 4],
        pub s: [u64; 4],
        pub v: &'a u8,
    }
    impl Encode for SigRef<'_> {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            black_box(self as *const _);
            varint_u64(e.writer(), black_box(1))
        }
    }
    #[repr(C)]
    pub struct Sig {
        pub r: [u64; 4],
        pub s: [u64; 4],
        pub v: u8,
    }
    impl Encode for Sig {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            SigRef {
                v: &self.v,
                r: self.r,
                s: self.s,
            }
            .encode(e)
        }
    }
    #[repr(C)]
    pub struct Block {
        pub tx: Vec<u8>,
        pub rest: [u64; 35],
    }
    impl Encode for Block {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            black_box(self as *const _);
            varint_u64(e.writer(), black_box(2))
        }
    }
    #[repr(C)]
    pub struct BlockHeader(pub [u64; 12]);
    impl Encode for BlockHeader {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            black_box(self as *const _);
            varint_u64(e.writer(), black_box(3))
        }
    }
    #[repr(C)]
    pub struct TcVote(pub [u64; 19]);
    impl Encode for TcVote {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            black_box(self as *const _);
            varint_u64(e.writer(), black_box(4))
        }
    }
    #[repr(C)]
    pub struct Status(pub [u64; 21]);
    impl Encode for Status {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            black_box(self as *const _);
            varint_u64(e.writer(), black_box(5))
        }
    }
    #[repr(C)]
    pub struct Qc(pub [u64; 13]);
    impl Encode for Qc {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            black_box(self as *const _);
            varint_u64(e.writer(), black_box(6))
        }
    }
    #[repr(C)]
    pub struct Tc {
        pub v: Vec<u8>,
        pub pad: u64,
    }
    impl Encode for Tc {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            black_box(self as *const _);
            varint_u64(e.writer(), black_box(7))
        }
    }
    #[repr(C)]
    pub struct Timeout(pub [u64; 3]);
    impl Encode for Timeout {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            black_box(self as *const _);
            varint_u64(e.writer(), black_box(8))
        }
    }
    pub enum TcOrTimeout {
        Tc(Tc),
        Timeout(Timeout),
    }
    impl Encode for TcOrTimeout {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            match self {
                TcOrTimeout::Tc(x) => x.encode(e),
                TcOrTimeout::Timeout(x) => x.encode(e),
            }
        }
    }
    #[repr(C)]
    pub struct PairMainSecond(pub [u64; 2]);
    impl Encode for PairMainSecond {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            black_box(self as *const _);
            varint_u64(e.writer(), black_box(9))
        }
    }
    #[repr(C)]
    pub struct Signed<T> {
        pub payload: T,
        pub sig: Sig,
    }
    impl<T: Encode> Encode for Signed<T> {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.sig.encode(e)?;
            self.payload.encode(e)?;
            Ok(())
        }
    }
    #[repr(C)]
    pub struct V4Data {
        pub qc: Qc,
        pub tc: TcOrTimeout,
        pub round: usize,
    }
    impl Encode for V4Data {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.round.encode(e)?;
            self.qc.encode(e)?;
            self.tc.encode(e)?;
            Ok(())
        }
    }
    #[repr(C)]
    pub struct PairTail {
        pub y: usize,
        pub a: [u8; 20],
        pub b: [u8; 20],
        pub x: u32,
    }
    #[repr(C)]
    pub struct PairRecInner {
        pub sig: Sig,
        pub tail: PairTail,
        pub c: [u8; 20],
    }
    impl PairTail {
        #[inline(never)]
        fn write_tail<E: Encoder>(&self, e: &mut E) -> Res {
            self.a.encode(e)?;
            self.b.encode(e)?;
            self.x.encode(e)?;
            self.y.encode(e)
        }
    }
    impl Encode for PairRecInner {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.sig.encode(e)?;
            if E::W::COUNT {
                self.tail.a.encode(e)?;
                self.tail.b.encode(e)?;
                self.tail.x.encode(e)?;
                self.tail.y.encode(e)?;
            } else {
                self.tail.write_tail(e)?;
            }
            self.c.encode(e)?;
            Ok(())
        }
    }
    #[repr(C)]
    pub struct HashNum {
        pub h: [u8; 32],
        pub n: usize,
    }
    impl Encode for HashNum {
        #[inline(always)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.n.encode(e)?;
            self.h.encode(e)?;
            Ok(())
        }
    }
}

pub mod m_body9 {
    use super::{m_types::*, *};
    pub enum Body9 {
        V0(Signed<Block>),
        V1(PairMainSecond),
        V2(Signed<BlockHeader>, [u8; 20]),
        V3(Signed<TcVote>),
        V4(V4Data),
        V5(Signed<Status>),
        V6(PairRecInner),
        V7(Arc<Vec<u8>>),
        V8(HashNum),
    }
    impl Encode for Body9 {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            match self {
                Body9::V0(x) => {
                    0u32.encode(e)?;
                    x.encode(e)?;
                    Ok(())
                }
                Body9::V1(x) => {
                    1u32.encode(e)?;
                    x.encode(e)?;
                    Ok(())
                }
                Body9::V2(x, a) => {
                    2u32.encode(e)?;
                    x.encode(e)?;
                    a.encode(e)?;
                    Ok(())
                }
                Body9::V3(x) => {
                    3u32.encode(e)?;
                    x.encode(e)?;
                    Ok(())
                }
                Body9::V4(d) => {
                    4u32.encode(e)?;
                    d.encode(e)?;
                    Ok(())
                }
                Body9::V5(x) => {
                    5u32.encode(e)?;
                    x.encode(e)?;
                    Ok(())
                }
                Body9::V6(x) => {
                    6u32.encode(e)?;
                    x.encode(e)?;
                    Ok(())
                }
                Body9::V7(x) => {
                    7u32.encode(e)?;
                    x.encode(e)?;
                    Ok(())
                }
                Body9::V8(x) => {
                    8u32.encode(e)?;
                    x.encode(e)?;
                    Ok(())
                }
            }
        }
    }
}

struct Batch(Vec<m_body9::Body9>);
impl Encode for Batch {
    #[inline(always)]
    fn encode<E: Encoder>(&self, out: &mut E) -> Res {
        let slice = self.0.as_slice();
        varint_usize(out.writer(), slice.len())?;
        for x in slice {
            x.encode(out)?;
        }
        Ok(())
    }
}
#[inline(never)]
fn reserve(v: &mut Vec<u64>, n: usize) {
    v.reserve(n)
}
fn main() {
    std::hint::black_box((
        batch as *const (),
        measure_word::<EncoderImpl<SizeWriter, Configuration>> as *const (),
        encode_to_vec_ref as *const (),
        reserve as *const (),
    ));
}

#[inline]
fn encode_to_vec_ref(val: &Batch, config: Configuration) -> Result<Vec<u8>, EncodeError> {
    let size = {
        let mut size_writer = EncoderImpl {
            writer: SizeWriter::default(),
            config,
        };
        val.encode(&mut size_writer)?;
        size_writer.into_writer().bytes_written
    };
    let mut vec_writer = EncoderImpl {
        writer: VecWriter::with_capacity(size),
        config,
    };
    val.encode(&mut vec_writer)?;
    Ok(vec_writer.into_writer().collect())
}

#[inline(never)]
fn batch(v: &Batch, c: Configuration) -> Result<Vec<u8>, EncodeError> {
    encode_to_vec_ref(v, c)
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<m_body9::Body9>() == 0x178);
    assert!(offset_of!(m_types::PairRecInner, tail) == 0x48);
    assert!(offset_of!(m_types::PairRecInner, c) == 0x80);
    assert!(size_of::<Res>() == 32);
    assert!(offset_of!(EncoderImpl<SizeWriter, Configuration>, writer) == 16);
    assert!(offset_of!(EncoderImpl<VecWriter, Configuration>, writer) == 16);
};

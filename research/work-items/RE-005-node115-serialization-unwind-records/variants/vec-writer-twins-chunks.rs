//! Three 0x810-byte chunk records into a Vec<u8>: node 115 0x2a01300, and 0x5b3e0b0 with cfg(plain).
use size_model::*;
use std::hint::black_box;

pub mod chunk {
    use super::*;
    #[repr(C)]
    pub struct Chunk { pub bytes: [u8; 2048], pub first: u64, pub second: u64 }
    impl Encode for Chunk {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.first.encode(e)?; self.second.encode(e)?; e.writer().write(&self.bytes)?; Ok(())
        }
    }
    #[repr(C)]
    pub struct ThreeChunks { pub a: Chunk, pub b: Chunk, pub c: Chunk }
    #[repr(C)]
    pub struct NegChunkForward { pub bytes: [u8; 2048], pub first: u64, pub second: u64 }
    impl Encode for NegChunkForward {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.first.encode(e)?; self.second.encode(e)?; e.writer().write(&self.bytes)
        }
    }
    #[repr(C)]
    pub struct NegThreeChunks { pub a: NegChunkForward, pub b: NegChunkForward, pub c: NegChunkForward }
}

pub mod entry {
    use super::{chunk::*, *};
    #[no_mangle] #[inline(never)]
    pub fn three_vec(x: &ThreeChunks, e: &mut Vecer) -> Res { x.a.encode(e)?; x.b.encode(e)?; x.c.encode(e)?; Ok(()) }
    #[cfg(neg)] #[no_mangle] #[inline(never)]
    pub fn neg_three_fwd(x: &NegThreeChunks, e: &mut Vecer) -> Res { x.a.encode(e)?; x.b.encode(e)?; x.c.encode(e) }
    #[no_mangle] #[inline(never)]
    pub fn three_size(x: &ThreeChunks, e: &mut Sizer) -> Res { x.a.encode(e)?; x.b.encode(e)?; x.c.encode(e)?; Ok(()) }
    #[inline(never)]
    pub fn tail_probe(a: u64) -> u64 { std::hint::black_box(a).wrapping_mul(3) }
}
pub mod uses {
    use super::{chunk::*, *};
    fn u<T: Encode>() { black_box(<T as Encode>::encode::<Vecer> as fn(&T, &mut Vecer) -> Res); black_box(<T as Encode>::encode::<Sizer> as fn(&T, &mut Sizer) -> Res); }
    #[inline(never)]
    pub fn all(v: &mut Vec<u64>, n: usize) {
        u::<Chunk>(); u::<u64>(); u::<usize>(); v.reserve(n);
        let mut s = Vecer { config: [0; 2], writer: VecWriter { inner: vec![] } };
        #[cfg(plain)]
        let _ = black_box(varint_u64(&mut s.writer, black_box(7)));
        #[cfg(not(plain))]
        let _ = black_box(varint_u64_ordered(&mut s.writer, black_box(Endian::Big), 7));
        let mut s = Sizer { config: [0; 2], writer: SizeWriter { bytes_written: 0 } };
        #[cfg(plain)]
        let _ = black_box(varint_u64(&mut s.writer, black_box(7)));
        #[cfg(not(plain))]
        let _ = black_box(varint_u64_ordered(&mut s.writer, black_box(Endian::Big), 7));
    }
}
fn main() {
    black_box(entry::tail_probe as fn(u64) -> u64);
    #[cfg(neg)]
    black_box(entry::neg_three_fwd as *const ());
    for p in [entry::three_vec as *const (), entry::three_size as *const ()] { black_box(p); }
    uses::all(&mut vec![], std::env::args().count());
}

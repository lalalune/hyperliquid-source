//! RE-005 node #115 0x2cd9710: <S as Decode>::decode for DecoderImpl<SliceReader, Configuration> (308 B). MIT.
//! S = {buf: 2048 bytes @0, a: usize @0x800, b: usize @0x808}; wire order a, b, buf. Names are stand-ins.
//! The buffer is two newtype layers (B(B0([u8; 2048]))) in their own module; B0 reads the array inline.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use bincode_fork::*;
pub mod types {
    use bincode_fork::*;
    pub struct B0(pub [u8; 2048]);
    impl Decode for B0 {
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            d.claim_bytes_read(2048)?;
            let mut a = [0u8; 2048];
            d.reader().read(&mut a)?;
            Ok(B0(a))
        }
    }
    pub struct B(pub B0);
    impl Decode for B {
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> { Ok(B(Decode::decode(d)?)) }
    }
}
pub mod msg {
    #[inline(never)]
    pub fn tail_probe(a: u64) -> u64 { std::hint::black_box(a).wrapping_mul(3) }
    use super::types::*;
    use bincode_fork::*;
    #[repr(C)]
    pub struct S { pub buf: B, pub a: usize, pub b: usize }
    impl Decode for S {
        #[inline(never)]
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            let a = Decode::decode(d)?;
            let b = Decode::decode(d)?;
            let buf = Decode::decode(d)?;
            Ok(S { buf, a, b })
        }
    }
}
fn main() {
    std::hint::black_box(msg::tail_probe as fn(u64) -> u64);
    std::hint::black_box(decode_from_slice::<msg::S, Configuration> as fn(&[u8], Configuration) -> Result<(msg::S, usize), DecodeError>);
}

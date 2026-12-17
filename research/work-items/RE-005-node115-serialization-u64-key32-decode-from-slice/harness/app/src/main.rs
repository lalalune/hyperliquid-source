#![allow(dead_code)]
//! RE-005 node #115 0x5821720: bincode_fork::decode_from_slice::<S, Configuration> (531 B). MIT.
//! S is a 40-byte record decoded as a u64 followed by a 32-byte key; the key sits at offset 0 in memory
//! (repr(C)), the u64 at offset 32. The type's real name is not recovered; K and S are stand-ins.
//! The key newtype lives in its own module and reads the array inline in its Decode impl.

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use bincode_fork::*;

pub mod types {
    use bincode_fork::*;

    pub struct K(pub [u8; 32]);

    impl Decode for K {
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            d.claim_bytes_read(32)?;
            let mut a = [0u8; 32];
            d.reader().read(&mut a)?;
            Ok(K(a))
        }
    }
}

pub mod msg {
    use super::types::*;
    use bincode_fork::*;

    #[repr(C)]
    pub struct S {
        pub a: K,
        pub n: u64,
    }

    impl Decode for S {
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            let n = Decode::decode(d)?;
            let a = Decode::decode(d)?;
            Ok(S { a, n })
        }
    }
}

fn main() {
    std::hint::black_box(
        decode_from_slice::<msg::S, Configuration> as fn(&[u8], Configuration) -> Result<(msg::S, usize), DecodeError>,
    );
}

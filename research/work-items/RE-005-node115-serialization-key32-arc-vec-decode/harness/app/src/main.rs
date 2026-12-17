#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use bincode_fork::*;
use std::hint::black_box;
use std::sync::Arc;

type Dec = DecoderImpl<SliceReader<'static>, Configuration>;

/// 32-byte key newtype; one wrapper layer around the bincode_fork [u8; 32] decode.
pub struct K(pub [u8; 32]);

impl Decode for K {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(K(Decode::decode(d)?))
    }
}

/// Key followed by a shared byte vector; repr(C) keeps the key at offset 0 and the Arc at 0x20.
#[repr(C)]
pub struct S {
    pub key: K,
    pub data: Arc<Vec<u8>>,
}

impl Decode for S {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(S { key: Decode::decode(d)?, data: Decode::decode(d)? })
    }
}

fn main() {
    black_box(<S as Decode>::decode::<Dec> as fn(&mut Dec) -> Result<S, DecodeError>);
}

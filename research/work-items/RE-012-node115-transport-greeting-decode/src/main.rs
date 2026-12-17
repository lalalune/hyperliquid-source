//! Compile only. Retain the concrete slice decode method for ELF inspection.
#![forbid(unsafe_code)]
use bincode_fork::{AllowedEnumVariants, DecodeError};
use net_utils::gossip::{BroadcastGroup, TcpGreeting, TcpId};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod scalar;

use scalar::{Decode, Reader, SliceReader};
type DecoderImpl<R> = scalar::DecoderImpl<R, scalar::Configuration>;

impl Decode for bool {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        match u8::decode(decoder)? {
            0 => Ok(false),
            1 => Ok(true),
            byte => Err(DecodeError::InvalidBooleanValue(byte)),
        }
    }
}

#[path = "../../../../src/net-utils/src/gossip/greeting/decode.rs"]
mod decode;

fn main() {
    std::hint::black_box(TcpGreeting::decode::<SliceReader<'_>> as *const ());
}

#[test]
fn specialization_agrees_with_shared_decoder() {
    // Exercise both u32 calls, including the 4/5-byte slow/fast boundary.
    for prefix in [&[1][..], &[0, 1][..]] {
        for tag in 0..=u8::MAX {
            for tail in 0..=5 {
                let wire = [prefix, &[tag], &vec![0; tail]].concat();
                for limit in [None, Some(4), Some(5), Some(8), Some(9)] {
                    let mut probe = DecoderImpl {
                        config: scalar::Configuration { limit },
                        reader: SliceReader { slice: &wire },
                        bytes_read: 0,
                    };
                    let config = limit.map_or_else(bincode_fork::standard, |n| {
                        bincode_fork::standard().with_limit_bytes(n as u64)
                    });
                    let mut shared = bincode_fork::DecoderImpl::new(
                        bincode_fork::SliceReader::new(&wire),
                        config,
                    );
                    assert_eq!(
                        TcpGreeting::decode(&mut probe),
                        <TcpGreeting as bincode_fork::Decode>::decode(&mut shared),
                        "{wire:?} limit {limit:?}"
                    );
                    assert_eq!(probe.bytes_read as u64, shared.bytes_read());
                    assert_eq!(probe.reader.slice, shared.reader().remaining());
                }
            }
        }
    }
}

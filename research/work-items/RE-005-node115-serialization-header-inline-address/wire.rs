#![forbid(unsafe_code)]
use bincode_fork::*;

pub fn address(
    decoder: &mut DecoderImpl<SliceReader, Configuration>,
) -> Result<[u8; 20], DecodeError> {
    Decode::decode(decoder)
}

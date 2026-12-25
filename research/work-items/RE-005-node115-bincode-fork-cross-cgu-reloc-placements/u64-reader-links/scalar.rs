use bincode_fork::*;

pub fn read(d: &mut DecoderImpl<SliceReader<'_>, Configuration>) -> Result<u64, DecodeError> {
    u64::decode(d)
}

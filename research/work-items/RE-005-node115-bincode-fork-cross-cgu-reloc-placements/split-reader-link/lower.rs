pub use index::lower_index;
pub mod index {
    use super::*;
    #[inline(never)]
    pub fn lower_index<R: Reader>(
        d: &mut DecoderImpl<R, Configuration>,
    ) -> Result<usize, DecodeError> {
        d.claim_bytes_read(8)?;
        let Some(buf) = d.reader.peek_read(9) else {
            return varint_decode_usize_slow(&mut d.reader, Endian::Little);
        };
        let (value, width) = match buf[0] {
            v @ 0..=250 => (usize::from(v), 1),
            251 => (
                u16::from_le_bytes(buf[1..3].try_into().unwrap()) as usize,
                3,
            ),
            252 => (
                u32::from_le_bytes(buf[1..5].try_into().unwrap()) as usize,
                5,
            ),
            253 => (usize::from_le_bytes(buf[1..9].try_into().unwrap()), 9),
            254 => return split::reject(IntegerType::Usize, IntegerType::U128),
            _ => return split::reject(IntegerType::Usize, IntegerType::Reserved),
        };
        d.reader.consume(width);
        Ok(value)
    }
}
pub fn read_index(
    d: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<usize, DecodeError> {
    lower_index(d)
}

impl Decode for i64 {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        d.claim_bytes_read(8)?;
        varint_decode_i64(d.reader(), Endian::Little)
    }
}

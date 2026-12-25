// MIT. Slice-backed little-endian specialization of the length reader.
impl Decode for u64 {
    #[inline(never)]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        decoder.claim_bytes_read(8)?;
        let reader = decoder.reader();
        if let Some(&marker @ (254 | 255)) = reader.peek_read(9).and_then(|s| s.first()) {
            return Err(DecodeError::InvalidIntegerType {
                expected: IntegerType::U32,
                found: if marker == 254 {
                    IntegerType::U128
                } else {
                    IntegerType::Reserved
                },
            });
        }
        let [marker] = {
            let mut first = [0];
            reader.read(&mut first)?;
            first
        };
        let width = match marker {
            0..=250 => return Ok(marker.into()),
            251 => 2,
            252 => 4,
            253 => 8,
            _ => {
                return Err(DecodeError::InvalidIntegerType {
                    expected: IntegerType::U64,
                    found: if marker == 254 {
                        IntegerType::U128
                    } else {
                        IntegerType::Reserved
                    },
                })
            }
        };
        let mut bytes = [0; 8];
        reader.read(&mut bytes[..width])?;
        Ok(u64::from_le_bytes(bytes))
    }
}

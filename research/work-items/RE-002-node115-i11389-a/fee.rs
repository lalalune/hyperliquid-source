#[inline(never)]
pub fn fee<W: Write>(
    s: &mut Serializer<W>,
    name: &'static str,
    rates: &(f64, f64, f64, f64),
) -> Result<(), Error> {
    use serde::ser::SerializeTuple;
    if name == MSGPACK_EXT_STRUCT_NAME {
        return Err(Error::InvalidDataModel("expected i8 and bytes"));
    }
    if s.config.bytes == BytesMode::ForceAll {
        let first = rates.0;
        encode::write_array_len(&mut s.wr, 4)?;
        encode::write_f64(&mut s.wr, first)?;
    } else {
        encode::write_array_len(&mut s.wr, 4)?;
        encode::write_f64(&mut s.wr, rates.0)?;
    }
    encode::write_f64(&mut s.wr, rates.1)?;
    encode::write_f64(&mut s.wr, rates.2)?;
    encode::write_f64(&mut s.wr, rates.3)?;
    let mut tuple = Tuple {
        se: s,
        len: 4,
        buf: Some(Vec::new()),
    };
    tuple.buf = None;
    tuple.end()
}

/// Probe for a struct variant field written to a borrowed vector.
#[inline(always)]
pub fn number(
    fields: &mut Compound<&mut Vec<u8>, PrettyFormatter>,
    key: &'static str,
    value: u64,
) -> Result<()> {
    let Compound::Map { .. } = fields else {
        unreachable!()
    };
    ser::SerializeMap::serialize_key(fields, key)?;
    let Compound::Map { ser, .. } = fields else {
        unreachable!()
    };
    let fmt = &mut ser.formatter;
    fmt.begin_object_value(&mut ser.writer).map_err(Error::io)?;
    fmt.write_u64(&mut *ser.writer, value).map_err(Error::io)?;
    fmt.end_object_value(&mut ser.writer).map_err(Error::io)
}

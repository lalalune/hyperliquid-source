impl<'a, F: Formatter + Default> Compound<'a, &mut Vec<u8>, F> {
    #[inline(always)]
    pub fn compact_field<T: Serialize + Copy>(&mut self, key: &str, value: &T) -> Result<()> {
        ser::SerializeMap::serialize_key(self, key)?;
        let copy = *value;
        match self {
            Compound::Map { ser, .. } => {
                ser.formatter
                    .begin_object_value(&mut ser.writer)
                    .map_err(Error::io)?;
                copy.serialize(&mut Serializer::with_formatter(
                    &mut *ser.writer,
                    F::default(),
                ))
            }
            _ => unreachable!(),
        }
    }
}

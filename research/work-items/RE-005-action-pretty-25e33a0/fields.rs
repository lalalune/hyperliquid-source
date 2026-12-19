impl<'a, 'v> Compound<'a, &'v mut Vec<u8>, PrettyFormatter<'static>> {
    #[inline(always)]
    /// Write the asset id
    pub fn asset(&mut self, key: &str, value: &u32) -> Result<()> {
        if matches!(self, Compound::RawValue { .. }) {
            return Err(invalid_raw_value());
        }
        ser::SerializeMap::serialize_key(self, key)?;
        match self {
            Compound::Map { ser, .. } => {
                ser.formatter
                    .begin_object_value(&mut ser.writer)
                    .map_err(Error::io)?;
                let w = &mut *ser.writer;
                let mut buf = itoa::Buffer::new();
                w.extend_from_slice(digits::<Self, _>(*value, &mut buf).as_bytes());
                ser.formatter
                    .end_object_value(&mut ser.writer)
                    .map_err(Error::io)
            }
            _ => invalid_map(),
        }
    }
}
#[inline(always)]
fn invalid_map() -> ! {
    unreachable!()
}
impl<'a, 'v> Compound<'a, &'v mut Vec<u8>, PrettyFormatter<'static>> {
    /// End the tagged structure
    #[inline(always)]
    pub fn finish(self) -> Result<()> {
        if let Compound::Map { ser, state } = self {
            if !matches!(state, State::Empty) {
                close_pretty(&mut ser.formatter, &mut *ser.writer);
            }
        }
        Ok(())
    }
}
#[inline(always)]
fn close_pretty(f: &mut PrettyFormatter<'_>, writer: &mut Vec<u8>) {
    f.current_indent -= 1;
    if f.has_value {
        writer.extend_from_slice(b"\n");
        for _ in 0..f.current_indent {
            append_part(writer, f.indent);
        }
    }
    writer.extend_from_slice(b"}");
}
#[cfg_attr(inline_indent, inline(always))]
fn append_part(writer: &mut Vec<u8>, s: &[u8]) {
    writer.extend_from_slice(s);
}

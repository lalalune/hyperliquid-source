impl<'a, 'b> Compound<'a, &'b mut Vec<u8>, PrettyFormatter<'static>> {
    /// Write a decimal number directly to the pretty buffer.
    #[inline(always)]
    pub fn number<I: itoa::Integer>(&mut self, read: impl FnOnce() -> I) -> Result<()> {
        match self {
            Compound::Map { ser, .. } => {
                ser.formatter
                    .begin_object_value(&mut ser.writer)
                    .map_err(Error::io)?;
                let out = &mut *ser.writer;
                #[inline(never)]
                fn digits<I: itoa::Integer>(v: I, b: &mut itoa::Buffer) -> &str {
                    b.format(v)
                }
                let mut buffer = itoa::Buffer::new();
                out.extend_from_slice(digits(read(), &mut buffer).as_bytes());
                ser.formatter
                    .end_object_value(&mut ser.writer)
                    .map_err(Error::io)
            }
            _ => invalid_map_state(),
        }
    }
}
#[inline(never)]
/// Write a nested map entry out of line.
pub fn nested<C: ser::SerializeMap, T: ?Sized + Serialize>(
    c: &mut C,
    k: &str,
    v: &T,
) -> core::result::Result<(), C::Error> {
    c.serialize_key(k)?;
    c.serialize_value(v)
}

impl<W: io::Write, F: Formatter> Compound<'_, W, F> {
    /// Access the serializer for a field after writing its key.
    #[inline(always)]
    pub fn map_value(&mut self, f: impl FnOnce(&mut Serializer<W, F>) -> Result<()>) -> Result<()> {
        match self {
            Compound::Map { ser, .. } => f(ser),
            _ => invalid_map_state(),
        }
    }
}
impl<W: io::Write, F: Formatter> Serializer<W, F> {
    /// Serialize a delimited object value.
    #[inline(always)]
    pub fn write_value<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<()> {
        self.formatter
            .begin_object_value(&mut self.writer)
            .map_err(Error::io)?;
        v.serialize(&mut *self)?;
        self.formatter
            .end_object_value(&mut self.writer)
            .map_err(Error::io)
    }
}

#[inline(always)]
fn invalid_map_state() -> ! {
    unreachable!()
}

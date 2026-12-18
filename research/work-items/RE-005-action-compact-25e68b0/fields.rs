/// Fragment writer
#[inline(never)]
pub fn write_part<W: ?Sized + io::Write>(w: &mut W, bytes: &[u8]) -> io::Result<()> {
    w.write_all(bytes)
}

impl<'a, W, F> Compound<'a, W, F>
where
    W: io::Write + core::ops::DerefMut,
    W::Target: io::Write,
    F: Formatter,
{
    /// Split a repeated field from its parent.
    #[inline(always)]
    pub fn outlined<T: Serialize + ?Sized>(&mut self, key: &'static str, x: &T) -> Result<()> {
        match self {
            Compound::Map { .. } => self.entry(key, x),
            _ => Err(invalid_raw_value()),
        }
    }
    #[inline(never)]
    /// Encode a map entry after checking the state.
    pub fn entry<T: Serialize + ?Sized>(&mut self, key: &'static str, x: &T) -> Result<()> {
        ser::SerializeMap::serialize_entry(self, key, x)
    }
}

impl<'v> Serializer<&'v mut Vec<u8>, CompactFormatter> {
    /// Compact object variant with one optional field.
    #[inline(always)]
    pub fn optional_field<T: Serialize>(
        &mut self,
        name: &str,
        key: &str,
        x: &Option<T>,
    ) -> Result<()> {
        let w = &mut *self.writer;
        let f = &mut self.formatter;
        f.begin_object(w).map_err(Error::io)?;
        format_escaped_str(w, f, name).map_err(Error::io)?;
        f.begin_object_value(w).map_err(Error::io)?;
        f.begin_object(w).map_err(Error::io)?;
        format_escaped_str(w, f, key).map_err(Error::io)?;
        f.begin_object_value(w).map_err(Error::io)?;
        match x {
            None => f.write_null(w).map_err(Error::io)?,
            Some(value) => value.serialize(&mut *self)?,
        }
        Ok(())
    }
}
impl<'a, 'v> Compound<'a, &'v mut Vec<u8>, CompactFormatter> {
    /// Finish an object variant with one present field.
    #[inline(always)]
    pub fn finish_pair(&mut self) -> Result<()> {
        if let Compound::Map { ser, .. } = self {
            close(ser.writer);
            close(ser.writer);
            Ok(())
        } else {
            unreachable!()
        }
    }
    /// Write a struct field via a serializer callback.
    #[inline(always)]
    pub fn field_with(
        &mut self,
        key: &str,
        emit: impl FnOnce(&mut Serializer<&'v mut Vec<u8>, CompactFormatter>) -> Result<bool>,
    ) -> Result<()> {
        if !matches!(self, Compound::Map { .. }) {
            return Err(invalid_raw_value());
        }
        if let Compound::Map { ser, state } = self {
            let ser = &mut **ser;
            ser.formatter
                .begin_object_key(&mut ser.writer, *state == State::First)
                .map_err(Error::io)?;
            *state = State::Rest;
            format_escaped_str(&mut *ser.writer, &mut ser.formatter, key).map_err(Error::io)?;
            ser.formatter
                .begin_object_value(&mut ser.writer)
                .map_err(Error::io)?;
            if emit(ser)? {
                self.finish_pair()?;
            }
            Ok(())
        } else {
            unreachable!()
        }
    }
}

#[inline(always)]
fn close(w: &mut Vec<u8>) {
    #[cfg(standard_end)]
    w.extend_from_slice(b"}");
    #[cfg(not(standard_end))]
    {
        w.reserve(1);
        let n = w.len();
        // SAFETY: reserve succeeded, so n indexes one spare byte.
        // Initialize that byte before extending the visible length.
        unsafe {
            w.as_mut_ptr().add(n).write(b'}');
            w.set_len(n + 1);
        }
    }
}

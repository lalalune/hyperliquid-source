impl<'a> Serializer<&'a mut Vec<u8>, CompactFormatter> {
    #[inline(always)]
    /// Write a quoted JSON string to a byte vector.
    pub fn quoted(&mut self, s: &str) {
        append_byte(self.writer, b'"');
        escape_vec::<CompactFormatter>(self.writer, s);
        append_byte(self.writer, b'"');
    }

    #[inline(always)]
    /// Write a compact JSON delimiter.
    pub fn punctuation(&mut self, p: u8) {
        append_byte(self.writer, p);
    }
}

#[inline(never)]
fn escape_vec<F: Formatter + Default>(out: &mut Vec<u8>, s: &str) {
    match format_escaped_str_contents(out, &mut F::default(), s) {
        Ok(()) => (),
        Err(_) => unreachable!("writes to Vec are infallible"),
    }
}

#[inline(always)]
fn append_byte(dst: &mut Vec<u8>, byte: u8) {
    dst.reserve(1);
    let len = dst.len();
    // SAFETY reserve above guarantees space for the single initialized byte.
    unsafe {
        dst.as_mut_ptr().add(len).write(byte);
        dst.set_len(len + 1);
    }
}
impl<'a, 'b> Compound<'a, &'b mut Vec<u8>, CompactFormatter> {
    #[inline(always)]
    pub fn close_fields(self, append: impl FnOnce(&mut Vec<u8>, &[u8])) -> Result<()> {
        if let Self::Map { ser, state } = self {
            if state != State::Empty {
                append(ser.writer, b"}");
            }
        }
        Ok(())
    }
}
impl<'a> Serializer<&'a mut Vec<u8>, CompactFormatter> {
    /// Append an unsigned integer.
    #[inline(always)]
    pub fn number(&mut self, n: &u64) {
        let w = &mut *self.writer;
        let mut b = itoa::Buffer::new();
        let text = b.format(*n);
        w.reserve(text.len());
        let offset = w.len();
        // SAFETY text borrows the independent integer buffer. The reservation covers the copy.
        unsafe {
            if !text.is_empty() {
                std::ptr::copy_nonoverlapping(
                    text.as_ptr(),
                    w.as_mut_ptr().add(offset),
                    text.len(),
                );
            }
            w.set_len(offset + text.len());
        }
    }
}
impl<'a, 'b> Compound<'a, &'b mut Vec<u8>, CompactFormatter> {
    /// Emit an ordinary compact string field.
    #[inline(always)]
    pub fn text_field(&mut self, key: &str, text: &String) -> Result<()> {
        match self {
            Self::Map { ser, state } => {
                let ser = &mut **ser;
                if *state != State::First {
                    ser.punctuation(b',');
                }
                *state = State::Rest;
                ser.quoted(key);
                ser.punctuation(b':');
                ser.quoted(text);
                Ok(())
            }
            #[cfg(feature = "raw_value")]
            Self::RawValue { .. } => Err(invalid_raw_value()),
            #[cfg(feature = "arbitrary_precision")]
            Self::Number { .. } => Err(invalid_number()),
        }
    }
}

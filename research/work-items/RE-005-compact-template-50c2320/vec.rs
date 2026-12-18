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

impl<'a> Serializer<&'a mut Vec<u8>, CompactFormatter> {
    /// Open a nested string field.
    #[inline(always)]
    pub fn parent(
        &mut self,
        tag: &str,
        key: &str,
    ) -> Result<Compound<'_, &'a mut Vec<u8>, CompactFormatter>> {
        let w = &mut *self.writer;
        append_byte(w, b'{');
        append_byte(w, b'"');
        escape_vec::<CompactFormatter>(w, tag);
        append_byte(w, b'"');
        append_byte(w, b':');
        append_byte(w, b'{');
        append_byte(w, b'"');
        escape_vec::<CompactFormatter>(w, key);
        append_byte(w, b'"');
        append_byte(w, b':');
        Ok(Compound::Map {
            ser: self,
            state: State::Rest,
        })
    }
}
impl<'a, 'b> Compound<'a, &'b mut Vec<u8>, CompactFormatter> {
    /// Final field.
    #[inline(always)]
    pub fn finish_hint<T: Serialize>(&mut self, key: &'static str, value: &T) -> Result<()> {
        if let Self::Map { .. } = self {
            let Self::Map { ser, state } = self else {
                unreachable!()
            };
            let s = &mut **ser;
            if *state != State::First {
                s.punctuation(b',');
            }
            *state = State::Rest;
            s.quoted(key);
            s.punctuation(b':');
            value.serialize(&mut *s)?;
            Ok(())
        } else if key == crate::raw::TOKEN {
            ser::SerializeStruct::serialize_field(self, crate::raw::TOKEN, value)
        } else {
            Err(invalid_raw_value())
        }
    }
}
impl<'a, 'b> Compound<'a, &'b mut Vec<u8>, CompactFormatter> {
    /// Close the payload object and the surrounding variant.
    #[inline(always)]
    pub fn close_variant(self) -> Result<()> {
        match self {
            Self::Map { ser, state } => {
                if state != State::Empty {
                    ser.punctuation(b'}');
                }
                ser.punctuation(b'}');
                Ok(())
            }
            #[cfg(feature = "raw_value")]
            Self::RawValue { .. } => unreachable!(),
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

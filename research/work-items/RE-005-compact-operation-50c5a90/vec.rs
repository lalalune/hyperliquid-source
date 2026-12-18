/// Output paths used by this probe.
pub trait ProbeOutput: io::Write {
    /// Write an object key through the formatter.
    fn emit_key<F: Formatter>(&mut self, f: &mut F, s: &str) -> io::Result<()> {
        self.emit_string(f, s)
    }
    /// Write a compact number.
    fn emit_num<T: ?Sized + Serialize>(&mut self, _v: &T) -> Result<()>
    where
        Self: Sized,
    {
        unreachable!()
    }
    /// Write the quoted representation.
    fn emit_string<F: Formatter>(&mut self, formatter: &mut F, value: &str) -> io::Result<()> {
        format_escaped_str(self, formatter, value)
    }
}
impl ProbeOutput for &mut Vec<u8> {
    #[inline(always)]
    fn emit_num<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<()> {
        v.serialize(&mut Serializer::new(&mut **self))
    }

    #[inline(always)]
    fn emit_key<F: Formatter>(&mut self, _: &mut F, s: &str) -> io::Result<()> {
        let w = &mut **self;
        probe_extend::<F>(w, b"\"");
        escape_string::<F>(w, s);
        probe_extend::<F>(w, b"\"");
        Ok(())
    }

    #[inline(always)]
    fn emit_string<F: Formatter>(&mut self, _: &mut F, value: &str) -> io::Result<()> {
        let w = &mut **self;
        append_byte(w, b'"');
        escape_string::<F>(w, value);
        append_byte(w, b'"');
        Ok(())
    }
}
#[inline(never)]
fn escape_string<F: Formatter>(out: &mut Vec<u8>, s: &str) {
    match format_escaped_str_contents(out, &mut CompactFormatter, s) {
        Ok(()) => (),
        Err(_) => unreachable!("writes to Vec are infallible"),
    }
}
impl<T: io::Write> ProbeOutput for std::io::BufWriter<T> {}
impl ProbeOutput for Vec<u8> {}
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

#[inline(never)]
/// Write bytes through the ordinary vector extension.
pub fn probe_extend<F>(w: &mut Vec<u8>, bytes: &[u8]) {
    w.extend_from_slice(bytes)
}
impl<'a, W: ProbeOutput, F: Formatter> Compound<'a, W, F> {
    #[inline]
    /// Ordinary field.
    pub fn ordinary<T>(&mut self, key: &'static str, value: &T) -> Result<()>
    where
        T: ?Sized + Serialize,
    {
        match self {
            Compound::Map { .. } => ser::SerializeMap::serialize_entry(self, key, value),
            #[cfg(feature = "arbitrary_precision")]
            Compound::Number { ser, .. } => {
                if key == crate::number::TOKEN {
                    value.serialize(NumberStrEmitter(ser))
                } else {
                    Err(invalid_number())
                }
            }
            #[cfg(feature = "raw_value")]
            Compound::RawValue { ser, .. } => {
                if key == crate::raw::TOKEN {
                    value.serialize(RawValueStrEmitter(ser))
                } else {
                    Err(invalid_raw_value())
                }
            }
        }
    }
}
impl<'a, W: ProbeOutput, F: Formatter> Compound<'a, W, F> {
    #[inline(never)]
    fn finish_variant(self) {
        match self {
            Compound::Map { ser, state } => {
                if state != State::Empty {
                    ser.writer.write_all(b"}").unwrap();
                }
                ser.writer.write_all(b"}").unwrap();
            }
            _ => unreachable!(),
        }
    }
}

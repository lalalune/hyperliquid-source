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

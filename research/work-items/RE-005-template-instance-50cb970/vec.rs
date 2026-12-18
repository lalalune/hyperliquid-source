impl<'a> Serializer<&'a mut Vec<u8>, CompactFormatter> {
    #[inline(always)]
    /// Write a quoted JSON string to a byte vector.
    pub fn quoted(&mut self, s: &str) {
        self.writer.extend_from_slice(b"\"");
        escape_vec::<CompactFormatter>(self.writer, s);
        self.writer.extend_from_slice(b"\"");
    }

    #[inline(always)]
    /// Write a compact JSON delimiter.
    pub fn punctuation(&mut self, p: u8) {
        self.writer.extend_from_slice(&[p]);
    }
}

#[inline(never)]
fn escape_vec<F: Formatter + Default>(out: &mut Vec<u8>, s: &str) {
    match format_escaped_str_contents(out, &mut F::default(), s) {
        Ok(()) => (),
        Err(_) => unreachable!("writes to Vec are infallible"),
    }
}

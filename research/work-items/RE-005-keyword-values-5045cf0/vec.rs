/// Output paths used by this probe.
pub trait ProbeOutput: io::Write {
    /// Write the quoted representation.
    fn emit_string<F: Formatter>(&mut self, formatter: &mut F, value: &str) -> io::Result<()> {
        format_escaped_str(self, formatter, value)
    }
}
impl ProbeOutput for &mut Vec<u8> {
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

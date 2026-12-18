/// Isolate writing one complete escaped string to a buffer.
#[inline(never)]
pub fn quoted<F: Formatter + Default>(buf: &mut Vec<u8>, value: &str) {
    let _ = format_escaped_str(buf, &mut F::default(), value);
}

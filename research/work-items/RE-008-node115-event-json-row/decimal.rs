// Keep both integer conversions out of line for the writer specialization.
#[inline(never)]
fn decimal<I: itoa::Integer, W: ?Sized>(value: I, buffer: &mut itoa::Buffer) -> &str {
    buffer.format(value)
}

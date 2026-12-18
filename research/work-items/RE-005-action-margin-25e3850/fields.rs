#[cfg_attr(inline_number, inline(always))]
#[cfg_attr(not(inline_number), inline(never))]
fn digits<T: itoa::Integer>(i: T, b: &mut itoa::Buffer) -> &str {
    b.format(i)
}
impl<'a, 'v> Compound<'a, &'v mut Vec<u8>, CompactFormatter> {
    #[inline(always)]
    /// Encode the final integer field.
    pub fn number<T: itoa::Integer>(&mut self, key: &str, i: T) -> Result<()> {
        self.field_with(key, |s| {
            let w = &mut *s.writer;
            let mut b = itoa::Buffer::new();
            w.extend_from_slice(digits(i, &mut b).as_bytes());
            Ok(false)
        })
    }
}

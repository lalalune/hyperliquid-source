// MIT. Compact, in-memory JSON probe. Data is the archive model's borrowed hex payload.
#[derive(Serialize)]
pub enum ReadPrecompileResult {
    Ok { gas_used: u64, bytes: Data },
    OutOfGas,
    Error,
    UnexpectedError,
}

struct JsonBuffer<'a>(&'a mut Vec<u8>);

impl std::io::Write for JsonBuffer<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.write_all(bytes)?;
        Ok(bytes.len())
    }

    #[inline(always)]
    fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        let v = &mut *self.0;
        if let [byte @ (b'{' | b'}' | b':' | b',' | b'[' | b']')] = bytes {
            v.reserve(1);
            // SAFETY: capacity is available. Initialize before publishing length.
            unsafe {
                v.as_mut_ptr().add(v.len()).write(*byte);
                v.set_len(v.len().unchecked_add(1));
            }
        } else {
            v.reserve(bytes.len());
            // SAFETY: the input is disjoint from the exclusively borrowed Vec.
            // reserve checked length + bytes.len() and provided the entire suffix.
            let n = v.len();
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), v.as_mut_ptr().add(n), bytes.len());
                v.set_len(n.unchecked_add(bytes.len()));
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

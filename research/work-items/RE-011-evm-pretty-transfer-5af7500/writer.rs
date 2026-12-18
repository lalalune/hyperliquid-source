// MIT. Vec-backed output for the second family of pretty JSON writers.
struct Buf<'a>(&'a mut Vec<u8>);

impl std::io::Write for Buf<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.write_all(bytes)?;
        Ok(bytes.len())
    }

    #[inline(always)]
    fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        let v = &mut *self.0;
        v.reserve(bytes.len());
        let n = v.len();
        // SAFETY: reserve checked the sum and provided space for all input.
        // The input slice is disjoint from the exclusively borrowed vector.
        // Both paths initialize the complete suffix before publishing its length.
        unsafe {
            let dest = v.as_mut_ptr().add(n);
            if let [byte] = bytes {
                dest.write(*byte);
                v.set_len(v.len().unchecked_add(1));
            } else {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), dest, bytes.len());
                v.set_len(n.unchecked_add(bytes.len()));
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn append_empty_single_and_bulk() {
    use std::io::Write;
    for cap in [0, 1, 2, 16, 1024] {
        let mut v = Vec::with_capacity(cap);
        let mut expected = Vec::new();
        for b in [&b""[..], b"{", b": ", &[0xff; 257], b"}", b""] {
            Buf(&mut v).write_all(b).unwrap();
            expected.extend_from_slice(b);
            assert_eq!(v, expected);
        }
    }
}

#[test]
fn native_pretty() {
    let native = L1ToEvmNative { wei: U256([0; 4]), user: H160([0xff; 20]) };
    let mut output = Vec::new();
    serde_json::to_writer_pretty(Buf(&mut output), &native).unwrap();
    assert_eq!(output, serde_json::to_vec_pretty(&native).unwrap());
    let text = String::from_utf8(output).unwrap();
    assert!(text.starts_with("{\n  \"wei\": "));
    assert!(text.contains(",\n  \"user\": "));
}

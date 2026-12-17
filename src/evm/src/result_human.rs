//! Concrete scalar human-readable precompile result serialization for node #115.
use node115_read_precompile_result::envelope::{
    write_envelope, EnvelopeWriter, ReadPrecompileResult,
};
use node115_read_precompile_result::result_string::append_result_string;

/// Append the result using lowercase prefixed hex strings for successful bytes.
/// Preserves the destination prefix and supports both field layouts. Allocation
/// follows Rust's Vec/String policy; native ABI, SIMD dispatch and unwind identity
/// are outside this safe successful-output interface.
pub fn append_human_result(
    value: ReadPrecompileResult<'_>,
    struct_as_map: bool,
    output: &mut Vec<u8>,
) {
    struct HumanWriter<'a>(&'a mut Vec<u8>);
    impl HumanWriter<'_> {
        fn put(&mut self, bytes: &[u8]) {
            if self.0.capacity() - self.0.len() < bytes.len() {
                self.0.reserve(bytes.len());
            }
            self.0.extend_from_slice(bytes);
        }
    }
    impl EnvelopeWriter for HumanWriter<'_> {
        fn remaining(&self) -> usize {
            self.0.capacity() - self.0.len()
        }
        fn reserve(&mut self, additional: usize) {
            self.0.reserve(additional);
        }
        fn append_reserved(&mut self, bytes: &[u8]) {
            self.0.extend_from_slice(bytes);
        }
        fn write_gas(&mut self, value: u64) -> Result<(), [u64; 2]> {
            if value < 0x80 {
                self.put(&[value as u8]);
            } else {
                let (marker, width) = if value < 0x100 {
                    (0xcc, 1)
                } else if value < 0x10000 {
                    (0xcd, 2)
                } else if value < 0x1_0000_0000 {
                    (0xce, 4)
                } else {
                    (0xcf, 8)
                };
                self.put(&[marker]);
                self.put(&value.to_be_bytes()[8 - width..]);
            }
            Ok(())
        }
        fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), [u64; 3]> {
            let text = crate::result_hex::format_result_bytes(bytes);
            append_result_string(&text, self.0);
            Ok(())
        }
    }
    write_envelope(value, struct_as_map, &mut HumanWriter(output))
        .expect("human-readable Vec writers return success");
}

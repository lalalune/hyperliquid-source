//! Exact variant-name mapping for node #115's ReadPrecompileResult visitors.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ReadPrecompileResultKind {
    Ok = 0,
    OutOfGas = 1,
    Error = 2,
    UnexpectedError = 3,
}

pub const VARIANTS: [&str; 4] = ["Ok", "OutOfGas", "Error", "UnexpectedError"];

impl ReadPrecompileResultKind {
    /// Match the complete name exactly and return its declaration-order variant.
    pub fn from_bytes(input: &[u8]) -> Option<Self> {
        match input {
            b"Ok" => Some(Self::Ok),
            b"OutOfGas" => Some(Self::OutOfGas),
            b"Error" => Some(Self::Error),
            b"UnexpectedError" => Some(Self::UnexpectedError),
            _ => None,
        }
    }

    pub const fn tag(self) -> u8 {
        self as u8
    }

    pub const fn name(self) -> &'static str {
        VARIANTS[self.tag() as usize]
    }

    /// Success word stored by the two observed name visitors.
    pub const fn visitor_word(self) -> u16 {
        0x09 | ((self.tag() as u16) << 8)
    }
}

#[cfg(test)]
mod tests {
    use super::{ReadPrecompileResultKind, VARIANTS};

    const CASES: &str =
        include_str!("../../../research/work-items/evm-call-outcome-codec-115/visitor-cases.tsv");

    fn columns(line: &str) -> Vec<&str> {
        line.split('\t').collect()
    }

    fn decode_hex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let digit = |b: u8| match b {
                    b'0'..=b'9' => b - b'0',
                    b'a'..=b'f' => b - b'a' + 10,
                    _ => panic!("invalid hex in committed evidence"),
                };
                digit(pair[0]) * 16 + digit(pair[1])
            })
            .collect()
    }

    #[test]
    fn matches_all_saved_visitor_rows() {
        let mut checked = 0;
        for line in CASES.lines().skip(1) {
            let row = columns(line);
            let input = if row[0] == "-" {
                Vec::new()
            } else {
                decode_hex(row[0])
            };
            let parsed = ReadPrecompileResultKind::from_bytes(&input);

            for column in [2, 3] {
                if let Some(kind) = parsed {
                    assert_eq!(row[column], format!("ok:0x{:x}", kind.visitor_word()));
                } else {
                    assert!(row[column].starts_with("err"));
                }
                checked += 1;
            }
            let expected_name = parsed.map(ReadPrecompileResultKind::name).unwrap_or("-");
            assert_eq!(row[4], expected_name, "input {}", row[0]);
        }
        assert_eq!(checked, 3_584);
    }

    #[test]
    fn names_and_declaration_order_match_the_packet() {
        for (tag, name) in VARIANTS.iter().enumerate() {
            let kind = ReadPrecompileResultKind::from_bytes(name.as_bytes()).unwrap();
            assert_eq!(kind.tag(), tag as u8);
            assert_eq!(kind.name(), *name);
        }
        assert_eq!(ReadPrecompileResultKind::from_bytes(b"ok"), None);
        assert_eq!(ReadPrecompileResultKind::from_bytes(b"Ok!"), None);
    }
}

pub mod envelope;

pub mod bytes_adapter {
    //! #115 byte-value adapter at ELF VA 0x531cd60. This recovers helper ordering
    //! and error propagation, not helper encodings, allocation policy or native ABI.

    /// The formatter's owned result is dropped on success, error and unwinding.
    /// A concrete formatter and MessagePack header/string writers remain required.
    pub trait BytesWriter {
        type Formatted: AsRef<str>;
        fn format_bytes(&mut self, bytes: &[u8]) -> Self::Formatted;
        fn write_string(&mut self, text: &str) -> Result<(), [u64; 2]>;
        fn write_binary_header(&mut self, length: u32) -> Result<(), [u64; 2]>;
        fn remaining(&self) -> usize;
        /// Must provide `additional` spare bytes or fail to return.
        fn reserve(&mut self, additional: usize);
        fn append_reserved(&mut self, bytes: &[u8]);
    }

    /// `human_readable` is the valid boolean at serializer +0x1a. A successful
    /// native return writes only its tag; this safe API does not model padding.
    pub fn write_bytes(
        bytes: &[u8],
        human_readable: bool,
        writer: &mut impl BytesWriter,
    ) -> Result<(), [u64; 3]> {
        let result = if human_readable {
            let formatted = writer.format_bytes(bytes);
            writer.write_string(formatted.as_ref())
        } else {
            writer.write_binary_header(bytes.len() as u32).map(|()| {
                if writer.remaining() < bytes.len() {
                    writer.reserve(bytes.len());
                }
                if !bytes.is_empty() {
                    writer.append_reserved(bytes);
                }
            })
        };
        result.map_err(|[code, payload]| [0x8000_0000_0000_0000, code, payload])
    }
}

pub mod result_string {
    //! String value writer used by #115's human-readable precompile result adapter.
    //! Recovered from ELF VA 0x57cf5d0; native ABI and allocator failures are excluded.

    /// Append a MessagePack string, preserving existing output. The original writer
    /// chooses its header from the low 32 length bits and copies the full payload.
    /// Each marker, length field and payload has its own reservation boundary.
    pub fn append_result_string(text: &str, output: &mut Vec<u8>) {
        fn put(output: &mut Vec<u8>, bytes: &[u8]) {
            if output.capacity() - output.len() < bytes.len() {
                output.reserve(bytes.len());
            }
            output.extend_from_slice(bytes);
        }
        let length = text.len() as u32;
        if length < 32 {
            put(output, &[0xa0 | length as u8]);
        } else {
            let (marker, width) = if length < 256 {
                (0xd9, 1)
            } else if length < 65536 {
                (0xda, 2)
            } else {
                (0xdb, 4)
            };
            put(output, &[marker]);
            put(output, &length.to_be_bytes()[4 - width..]);
        }
        put(output, text.as_bytes());
    }
}

pub mod mapped;

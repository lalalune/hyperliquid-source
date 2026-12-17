// Differential checks against the repository's vendored serde_json 1.0.154.
use node115_json_string_scanner::{Output, scan_bytes};
use serde_core::de::{Deserializer, Error, Visitor};
use std::fmt;

struct Bytes;

impl<'de> Visitor<'de> for Bytes {
    type Value = Vec<u8>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("quoted bytes")
    }

    fn visit_bytes<E: Error>(self, value: &[u8]) -> Result<Vec<u8>, E> {
        Ok(value.to_vec())
    }
}

fn compare(body: &[u8]) {
    let mut input = vec![b'"'];
    input.extend_from_slice(body);
    input.push(b'"');
    let mut reference = serde_json::Deserializer::from_slice(&input);
    let expected = (&mut reference)
        .deserialize_bytes(Bytes)
        .and_then(|v| {
            reference.end()?;
            Ok(v)
        })
        .ok();
    let mut scratch = Vec::new();
    let mut cursor = 1;
    let actual = scan_bytes(&input, &mut cursor, &mut scratch)
        .ok()
        .and_then(|out| {
            let (Output::Scratch(bytes) | Output::Borrowed(bytes)) = out;
            (cursor == input.len()).then(|| bytes.to_vec())
        });
    assert_eq!(actual, expected, "{body:?}");
}

fn main() {
    let mut count = 0usize;
    let mut check = |input: &[u8]| {
        compare(input);
        count += 1;
    };
    for byte in 0..=255 {
        check(&[byte]);
        check(&[b'\\', byte]);
    }
    for code_unit in 0..=u16::MAX {
        check(format!("\\u{code_unit:04x}").as_bytes());
    }
    for high in [0xd800, 0xd801, 0xdbff] {
        for next in [0, 0x7f, 0xd7ff, 0xd800, 0xdbff, 0xdc00, 0xdfff, 0xffff] {
            check(format!("\\u{high:04x}\\u{next:04x}\\uDC01").as_bytes());
        }
        for suffix in [r"\n", r"\x", r"\u12", r"\uX000", "a", "}", r"\\"] {
            check(format!("\\u{high:04x}{suffix}").as_bytes());
        }
    }
    for n in [2047, 2048, 2049] {
        check(&vec![b'x'; n]);
    }
    println!("{count} quoted-byte results matched serde_json 1.0.154 deserialize_bytes");
}

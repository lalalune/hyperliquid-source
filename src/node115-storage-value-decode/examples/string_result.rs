//! Offline storage string visitor for complete synthetic payloads.
use node115_storage_value_decode::visitor::visit_word;

struct Encoding {
    index: usize,
    length: Option<u8>,
}

impl std::fmt::Display for Encoding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.length {
            Some(n) => write!(
                f,
                "invalid utf-8 sequence of {} bytes from index {}",
                n, self.index
            ),
            None => write!(
                f,
                "incomplete utf-8 byte sequence from index {}",
                self.index
            ),
        }
    }
}

#[inline(never)]
pub fn string_payload(bytes: &[u8]) -> Result<[u64; 4], String> {
    match std::str::from_utf8(bytes) {
        Ok(text) => Err(format!(
            "invalid type: string {text:?}, expected 256 bits of binary data in big endian order"
        )),
        Err(_) if bytes.len() == 32 => Ok(visit_word(bytes).unwrap()),
        Err(error) => Err(format!(
            "string found to be invalid utf8: {}",
            &Encoding {
                index: error.valid_up_to(),
                length: error.error_len().map(|n| n as u8)
            }
        )),
    }
}

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let bytes: Vec<_> = (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect();
        match string_payload(&bytes) {
            Ok(word) => println!("{word:?}"),
            Err(message) => println!("{message}"),
        }
    }
}

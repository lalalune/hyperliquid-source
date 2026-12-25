// MIT. Compile the actual Rust leaf and its predecessor in separate modules.
#![forbid(unsafe_code)]
use std::io::{self, BufRead};

#[derive(Debug, Eq, PartialEq)]
enum ContentsError {
    InvalidLz4,
}

#[path = "current.rs"]
mod lz4;
#[path = "prior.rs"]
mod prior;

fn parse(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    assert_eq!(s.len() % 2, 0);
    s.as_bytes()
        .chunks_exact(2)
        .map(|x| u8::from_str_radix(std::str::from_utf8(x).unwrap(), 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".into();
    }
    use std::fmt::Write;
    let mut text = String::new();
    for x in bytes {
        write!(text, "{x:02x}").unwrap();
    }
    text
}

fn compare(frame: &[u8], version: u32, dictionary: &[u8]) -> String {
    let header = lz4::split_size(frame, version);
    assert_eq!(header, prior::split_size(frame, version));
    let Ok((size, input)) = header else {
        return "reject".into();
    };
    assert!(size < 200_000);
    let mut out = Vec::with_capacity(size);
    let mut old = Vec::with_capacity(size);
    let mut empty = Vec::with_capacity(size);
    assert_eq!(
        prior::expand(input, size, &mut old),
        lz4::expand(input, size, &mut empty),
    );
    assert_eq!(old, empty);
    let result = lz4::expand_with_dictionary(input, size, &mut out, dictionary);
    assert!(out.len() <= size);
    if dictionary.is_empty() {
        assert_eq!(out, old);
    }
    if result.is_err() {
        "reject".into()
    } else {
        hex(&out)
    }
}

fn main() {
    // Native int truncation of huge capacities is outside this experiment.
    for version in 0..=5 {
        let header = if version < 2 {
            (1u64 << 31).to_le_bytes().to_vec()
        } else {
            vec![128, 128, 128, 128, 8]
        };
        assert_eq!(
            lz4::split_size(&header, version),
            Err(ContentsError::InvalidLz4)
        );
    }
    for history in [&[][..], &b"dictionary"[..]] {
        let mut out = Vec::with_capacity(12);
        let zero = [3, 0, 0, 80, 1, 2, 3, 4, 5];
        assert_eq!(
            lz4::expand_with_dictionary(&zero, 12, &mut out, history),
            Err(ContentsError::InvalidLz4)
        );
        let mut oversized = vec![4];
        assert_eq!(
            lz4::expand_with_dictionary(&[0], 0, &mut oversized, history),
            Err(ContentsError::InvalidLz4)
        );
    }
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_ascii_whitespace();
        let id = fields.next().unwrap();
        let version = fields.next().unwrap().parse::<u32>().unwrap();
        assert!(matches!(fields.next(), Some("4" | "5")));
        let history = parse(fields.next().unwrap());
        let frame = parse(fields.next().unwrap());
        assert_eq!(fields.next(), None);
        println!("{id} {}", compare(&frame, version, &history));
    }
}

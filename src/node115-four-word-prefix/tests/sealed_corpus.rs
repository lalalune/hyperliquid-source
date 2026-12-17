//! Replays every row evaluated from the node #115 body 0x2ce1730..0x2ce198a.
//! The rows were sealed before this crate was written and include the bytes
//! consumed and the running charge after each failure.
use node115_four_word_prefix::{Decoder, Error};
use node115_u64_reader_state::Error as ReadError;

macro_rules! packet {
    ($name:literal) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../research/work-items/RE-005-four-word-prefix-115/",
            $name
        ))
    };
}

#[test]
fn every_sealed_row_matches() {
    let inputs: Vec<_> = packet!("inputs.jsonl").lines().collect();
    let expected: Vec<_> = packet!("expected.jsonl").lines().collect();
    assert_eq!((inputs.len(), expected.len()), (4293, 4293));
    let mut decoded = 0;
    for (row, (line, want)) in inputs.iter().zip(&expected).enumerate() {
        let (hex, rest) = line[2..].split_once("\",").unwrap();
        let (limit, charged) = rest.strip_suffix(']').unwrap().split_once(',').unwrap();
        let input: Vec<u8> = (0..hex.len() / 2)
            .map(|at| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).unwrap())
            .collect();
        let limit = (limit != "null").then(|| limit.parse().unwrap());
        let mut decoder = Decoder::new(&input, limit, charged.parse().unwrap());
        let result = match decoder.decode() {
            Ok(fields) => {
                decoded += 1;
                let [a, b, c, d] = fields.words;
                let tail = fields.tail.map_or("null".into(), |tail| tail.to_string());
                format!("[\"ok\",[{a},{b},{c},{d}],{tail}]")
            }
            Err(Error::Mode { found_raw }) => format!("[\"mode\",{found_raw}]"),
            Err(Error::Read(ReadError::UnexpectedEnd { additional })) => {
                format!("[\"end\",{additional}]")
            }
            Err(Error::Read(ReadError::Limit)) => "[\"limit\"]".into(),
            Err(Error::Read(ReadError::Invalid {
                expected_raw,
                found_raw,
            })) => format!("[\"invalid\",{expected_raw},{found_raw}]"),
        };
        let consumed = input.len() - decoder.remaining().len();
        let actual = format!("[{result},{consumed},{}]", decoder.charged());
        assert_eq!(actual, *want, "row {row}");
    }
    assert!(decoded > 0 && decoded < inputs.len());
}

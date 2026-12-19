#![forbid(unsafe_code)]
//! Structural RLP decoding only. Compare with the existing #115 value/cursor model.
use alloy_primitives::{Signature, U256};
use alloy_rlp::{Decodable, Error, Result};
use node115_rlp_flag_pair::{FlagPair, Reader};

#[inline(never)]
fn read(input: &mut &[u8]) -> Result<Signature> {
    Signature::decode_rlp_vrs(input, |buf| bool::decode(buf))
}

#[inline(never)]
fn word(input: &mut &[u8]) -> Result<U256> {
    U256::decode(input)
}

fn code(error: Error) -> u8 {
    match error {
        Error::Overflow => 0,
        Error::LeadingZero => 1,
        Error::InputTooShort => 2,
        Error::NonCanonicalSingleByte => 3,
        Error::NonCanonicalSize => 4,
        Error::UnexpectedList => 7,
        Error::Custom("invalid bool value, must be 0 or 1") => 9,
        other => panic!("unexpected error {other:?}"),
    }
}

fn check(input: &[u8]) -> (std::result::Result<FlagPair, u8>, usize) {
    let mut model = Reader::new(input);
    let mut rest = input;
    let value = read(&mut rest)
        .map(|sig| FlagPair {
            flag: sig.v(),
            first: sig.r().into_limbs(),
            second: sig.s().into_limbs(),
        })
        .map_err(code);
    assert_eq!(value, model.read_flag_pair().map_err(|err| err.code));
    assert_eq!(rest, model.remaining());
    let used = model.consumed();

    let mut scalar = Reader::new(input);
    let mut rest = input;
    let actual = word(&mut rest).map(U256::into_limbs).map_err(code);
    assert_eq!(actual, scalar.read_word256().map_err(|err| err.code));
    assert_eq!(rest, scalar.remaining());
    (value, used)
}

fn main() {
    let fixtures =
        include_str!("../../../research/work-items/RE-005-node115-rlp-flag-pair/predictions.tsv");
    let mut frozen = 0;
    for row in fixtures.lines().filter(|s| !s.starts_with('#')) {
        let fields: Vec<_> = row.split('\t').collect();
        let hex = fields[1];
        let input: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let (result, used) = check(&input);
        assert_eq!(used.to_string(), fields[3], "{}", fields[0]);
        match result {
            Ok(pair) => {
                assert_eq!(fields[2], "-");
                assert_eq!(pair.flag.to_string(), fields[4]);
                for (word, expected) in [(pair.first, fields[5]), (pair.second, fields[6])] {
                    assert_eq!(word.map(|n| n.to_string()).join(","), expected);
                }
            }
            Err(error) => assert_eq!(error.to_string(), fields[2]),
        }
        frozen += 1;
    }
    assert_eq!(frozen, 20);

    // Each byte pair starts at the flag, first integer or second integer.
    // The preceding fields are canonical empty strings.
    for field in 0..3 {
        let mut data = [0x80; 4];
        for pair in 0..=u16::MAX {
            data[field..field + 2].copy_from_slice(&pair.to_be_bytes());
            let _ = check(&data[..field + 2]);
        }
    }
    println!("{frozen} frozen rows and 196608 two-byte cases: values, errors and cursor agree");
}

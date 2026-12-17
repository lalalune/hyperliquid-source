//! Built separately by RE-001-node115-part-foundation-46-proof with rustc-hex 2.1.0.
use cid_address::{AddressError, AddressError::*, parse_cid_address};
use rustc_hex::{
    FromHexError::{InvalidHexCharacter, InvalidHexLength},
    FromHexIter,
};

#[path = "../../../node115-base/src/address_text.rs"]
mod baseline;

fn reference(input: &str) -> Result<[u8; 20], AddressError> {
    let start = if input.starts_with("0x") { 2 } else { 0 };
    if input.len() < start + 40 {
        return Err(TooShort);
    }
    let end = input.len() - 40;
    if !input.is_char_boundary(end) {
        return Err(SplitCodePoint);
    }
    if input[start..end].chars().any(|c| c != '0') {
        return Err(NonzeroPadding);
    }
    let suffix = &input[end..];
    let skip = 2 * usize::from(suffix.starts_with("0x"));
    let mut iter = FromHexIter::new(&suffix[skip..]);
    let mut out = [0; 20];
    for slot in &mut out {
        match iter.next() {
            None | Some(Err(InvalidHexLength)) => return Err(AddressError::InvalidHexLength),
            Some(Err(InvalidHexCharacter(character, offset))) => {
                return Err(InvalidHex { character, offset });
            }
            Some(Ok(byte)) => *slot = byte,
        }
    }
    assert!(iter.next().is_none());
    Ok(out)
}

fn main() {
    let mut counts = [0usize; 6];
    let mut mismatches = 0;
    let mut check = |input: &str| {
        let expected = reference(input);
        assert_eq!(baseline::parse_address20(input).ok(), expected.ok());
        if parse_cid_address(input) != expected {
            mismatches += 1;
        }
        counts[match expected {
            Ok(_) => 0,
            Err(TooShort) => 1,
            Err(SplitCodePoint) => 2,
            Err(NonzeroPadding) => 3,
            Err(InvalidHex { .. }) => 4,
            Err(AddressError::InvalidHexLength) => 5,
        }] += 1;
    };
    for prefix in ["", "0x", "0x000", "0x0000x", "0X"] {
        for n in 0..=44 {
            check(&format!("{prefix}{}", "0".repeat(n)));
        }
        for at in 0..40 {
            for c in (0u8..128).map(char::from).chain(['é', '水', '🦀']) {
                let mut body = "A5".repeat(20);
                body.replace_range(at..at + 1, &c.to_string());
                check(&format!("{prefix}{body}"));
            }
        }
    }
    for at in 0..38 {
        for c in (0u8..128).map(char::from).chain(['é', '水', '🦀']) {
            if at + c.len_utf8() <= 38 {
                let mut digits = "0".repeat(38);
                digits.replace_range(at..at + c.len_utf8(), &c.to_string());
                check(&format!("0x0000x{digits}"));
            }
        }
    }
    for at in [0, 19, 38] {
        let mut body = [b'f'; 40];
        for a in 0..128 {
            for b in 0..128 {
                body[at] = a;
                body[at + 1] = b;
                check(std::str::from_utf8(&body).unwrap());
            }
        }
    }
    println!(
        "total={} ok/short/split/padding/char/length={counts:?} mismatches={mismatches}",
        counts.iter().sum::<usize>()
    );
    if mismatches != 0 {
        std::process::exit(2);
    }
}

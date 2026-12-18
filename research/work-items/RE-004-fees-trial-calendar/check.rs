// SPDX-License-Identifier: MIT
//! Independent model controls for the FeeTrial expiry field.
use model::trial;

fn observe(text: &str) -> Result<String, String> {
    assert!(text.len() < 32);
    let mut wire = vec![0x81, 0xa1, b'e', 0xa0 | text.len() as u8];
    wire.extend_from_slice(text.as_bytes());
    trial(&wire)
        .map(|value| value.unwrap().e.0.to_string())
        .map_err(|error| error.to_string())
}

#[test]
fn valid() {
    for (text, canonical) in [
        ("2000-02-29", "2000-02-29"),
        (" 2024 - 2-29 ", "2024-02-29"),
        ("0000-01-01", "0000-01-01"),
        ("-0001-12-31", "-0001-12-31"),
        ("+10000-01-01", "+10000-01-01"),
    ] {
        assert_eq!(observe(text).unwrap(), canonical);
    }
}

#[test]
fn rejection_order() {
    // String payloads from the branch table at 0x4b7294.
    let range = "input is out of range";
    for (text, expected) in [
        ("1900-02-29", range),
        ("2000-13-01", range),
        ("2000-00-01", range),
        ("2000-02-30", range),
        ("2024/02/29", "input contains invalid characters"),
        ("2024-", "premature end of input"),
        ("2024-02-29.", "trailing input"),
        // Calendar validation follows the remainder check. Field bounds precede it.
        ("1900-02-29x", "trailing input"),
        ("2000-13-01x", range),
    ] {
        assert_eq!(observe(text).unwrap_err(), expected, "{text}");
    }
}

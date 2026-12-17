// SPDX-License-Identifier: MIT
// Authored probe: run only against the locally licensed source library.
extern crate rust_decimal;
use rust_decimal::Decimal;
use std::str::FromStr;
fn main() {
    for text in ["", ".", ".0", ".9", ".10", ".0001", "._", "..", ".+", ".-", ".a", "0.", "-.0", "-.1"] {
        let got = Decimal::from_str(text);
        println!("{text:?}\t{got:?}");
        match text {
            "" | "." | "._" | ".." | ".+" | ".-" | ".a" => assert!(got.is_err()),
            _ => assert!(got.is_ok()),
        }
    }
    for byte in 0..=127u8 {
        let bytes=[b'.',byte];
        let text=std::str::from_utf8(&bytes).unwrap();
        assert_eq!(Decimal::from_str(text).is_ok(), byte.is_ascii_digit(), "{byte}");
    }
    assert_eq!(Decimal::from_str(".0001").unwrap().scale(),4);
    assert_eq!(Decimal::from_str(".9").unwrap().mantissa(),9);
    println!("PASS: 14 boundary strings, 128 ASCII byte classes, scale/coefficient checks");
}

// Copyright 2015-2020 Parity Technologies
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.
// Modified excerpt for #115. Omitted unrelated code, supplied opaque Token and test harness.







































#[derive(Debug)]
enum Mediate<'a> {
	// head
	Raw(u32, &'a Token),
	RawArray(Vec<Mediate<'a>>),

	// head + tail
	Prefixed(u32, &'a Token),
	PrefixedArray(Vec<Mediate<'a>>),
	PrefixedArrayWithLength(Vec<Mediate<'a>>),
}

impl Mediate<'_> {
	fn head_len(&self) -> u32 {
		match self {
			Mediate::Raw(len, _) => 32 * len,
			Mediate::RawArray(ref mediates) => mediates.iter().map(|mediate| mediate.head_len()).sum(),
			Mediate::Prefixed(_, _) | Mediate::PrefixedArray(_) | Mediate::PrefixedArrayWithLength(_) => 32,
		}
	}

	fn tail_len(&self) -> u32 {
		match self {
			Mediate::Raw(_, _) | Mediate::RawArray(_) => 0,
			Mediate::Prefixed(len, _) => 32 * len,
			Mediate::PrefixedArray(ref mediates) => mediates.iter().fold(0, |acc, m| acc + m.head_len() + m.tail_len()),
			Mediate::PrefixedArrayWithLength(ref mediates) => {
				mediates.iter().fold(32, |acc, m| acc + m.head_len() + m.tail_len())
			}
		}
	}
}
#[derive(Debug)] struct Token;
#[no_mangle]
fn pair(m: &Mediate<'_>) -> (u32,u32) {(m.head_len(),m.tail_len())}

#[test]
fn bridge_and_limits() {
    use Mediate::*;
    let word = || Raw(1, &Token);
    assert_eq!(pair(&RawArray(vec![word(), word()])), (64, 0));
    let max = u32::MAX / 32;
    assert_eq!(pair(&Raw(max, &Token)), (max * 32, 0));
    assert_eq!(pair(&Prefixed(max, &Token)), (32, max * 32));
    let cases = [
        Raw(max + 1, &Token),
        RawArray(vec![Raw(max, &Token), word()]),
        Prefixed(max + 1, &Token),
        PrefixedArray(vec![Prefixed(max, &Token)]),
        PrefixedArrayWithLength(vec![Raw(max, &Token)]),
    ];
    for case in cases {
        assert!(std::panic::catch_unwind(|| pair(&case)).is_err());
    }
}

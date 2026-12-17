#![forbid(unsafe_code)]
use serde::Deserialize;

#[derive(Debug, Deserialize, PartialEq)]
enum Choice {
    First,
    Second,
}

#[derive(Debug, Deserialize, PartialEq)]
struct Request {
    choice: Choice,
}

fn decode(input: &[u8]) -> Result<Request, rmp_serde::decode::Error> {
    rmp_serde::from_slice(input)
}

fn main() {
    std::hint::black_box(decode as *const ());
}

#[test]
fn identifiers() {
    assert_eq!(
        decode(b"\x81\xa6choice\xa5First").unwrap().choice,
        Choice::First
    );
    for input in [
        &b"\x81\xa6choice\xa5Third"[..],
        b"\x81\xc2\x00",
        b"\x81\xa6choice\xc2",
    ] {
        assert!(decode(input).is_err());
    }
}

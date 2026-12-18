use serde::Serialize;
use serde_json::{ser::PrettyFormatter, Serializer};

#[derive(Serialize)]
pub struct Stake {
    #[serde(rename = "e")]
    effective: u64,
    #[serde(rename = "t")]
    target: u64,
}

#[no_mangle]
pub fn pretty(
    stake: &Stake,
    writer: &mut Serializer<&mut Vec<u8>, PrettyFormatter>,
) -> serde_json::Result<()> {
    stake.serialize(writer)
}

#[test]
fn stake_keys_and_indentation() {
    let stake = Stake {
        effective: 0,
        target: u64::MAX,
    };
    for indent in [b"".as_slice(), b"  ", b"\t"] {
        let space = std::str::from_utf8(indent).unwrap();
        let expected = format!("{{\n{space}\"e\": 0,\n{space}\"t\": 18446744073709551615\n}}");
        for capacity in 0..=expected.len() {
            let mut out = Vec::with_capacity(capacity);
            let formatter = PrettyFormatter::with_indent(indent);
            pretty(&stake, &mut Serializer::with_formatter(&mut out, formatter)).unwrap();
            assert_eq!(out, expected.as_bytes());
        }
    }
}

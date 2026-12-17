use serde::{Serialize, Serializer};

pub struct Address(pub [u8; 20]);

#[inline(never)]
pub fn hex<S: Serializer>(out: &mut [u8], bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    const DIGITS: &[u8] = b"0123456789abcdef";
    out[..2].copy_from_slice(b"0x");
    for (pair, b) in out[2..].chunks_exact_mut(2).zip(bytes) {
        pair[0] = DIGITS[(b >> 4) as usize];
        pair[1] = DIGITS[(b & 15) as usize];
    }
    s.serialize_str(std::str::from_utf8(out).unwrap())
}

impl Serialize for Address {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        hex(&mut [0; 42], &self.0, s)
    }
}

#[derive(Serialize)]
pub struct WithdrawalVote {
    pub destination: Address,
    pub usd: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_and_zero_vote() {
        assert_eq!(std::mem::size_of::<WithdrawalVote>(), 32);
        assert_eq!(std::mem::offset_of!(WithdrawalVote, usd), 0);
        assert_eq!(std::mem::offset_of!(WithdrawalVote, destination), 8);
        let vote = WithdrawalVote {
            destination: Address([0; 20]),
            usd: 0,
        };
        assert_eq!(
            serde_json::to_string_pretty(&vote).unwrap(),
            concat!(
                "{\n  \"destination\": \"0x0000000000000000000000000000000000000000\",",
                "\n  \"usd\": 0\n}"
            )
        );
    }

    #[test]
    fn nested_max_and_leading_zero() {
        let vote = WithdrawalVote {
            destination: Address([
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f, 0x10, 0x11, 0xfe, 0xff,
            ]),
            usd: u64::MAX,
        };
        let mut bytes = Vec::new();
        let fmt = serde_json::ser::PrettyFormatter::with_indent(b"\t");
        [vote]
            .serialize(&mut serde_json::Serializer::with_formatter(&mut bytes, fmt))
            .unwrap();
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            concat!(
                "[\n\t{\n\t\t\"destination\": \"0x000102030405060708090a0b0c0d0e0f1011feff\",",
                "\n\t\t\"usd\": 18446744073709551615\n\t}\n]"
            )
        );
    }
}

#[derive(Serialize)]
pub struct DepositVote {
    pub user: Address,
    pub usd: u64,
}

#[test]
fn same_payload_has_distinct_tracker_keys() {
    let deposit = DepositVote {
        user: Address([0xab; 20]),
        usd: 42,
    };
    let withdrawal = WithdrawalVote {
        destination: Address([0xab; 20]),
        usd: 42,
    };
    assert_eq!(std::mem::offset_of!(DepositVote, usd), 0);
    assert_eq!(std::mem::offset_of!(DepositVote, user), 8);
    let json = serde_json::to_string_pretty(&deposit).unwrap();
    assert_eq!(
        json,
        format!(
            "{{\n  \"user\": \"0x{}\",\n  \"usd\": 42\n}}",
            "ab".repeat(20)
        )
    );
    assert_eq!(
        serde_json::to_string_pretty(&withdrawal).unwrap(),
        json.replace("\"user\"", "\"destination\"")
    );
}

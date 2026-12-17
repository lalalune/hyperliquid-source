#![forbid(unsafe_code)]
use serde::{Serialize, Serializer};

pub struct Address(pub [u8; 20]);

#[derive(Serialize)]
pub struct DepositVote {
    pub user: Address,
    pub usd: u64,
}

#[derive(Serialize)]
pub struct WithdrawalVote {
    pub destination: Address,
    pub usd: u64,
}

impl Serialize for Address {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(to_hex_raw(&mut [0; 42], &self.0, false))
    }
}

// Model the out-of-line hex helper. The address path always keeps leading zeros.
#[inline(never)]
pub fn to_hex_raw<'a>(out: &'a mut [u8], data: &[u8], trim: bool) -> &'a str {
    let digits = b"0123456789abcdef";
    out[..2].copy_from_slice(b"0x");
    let mut next = 2;
    for &byte in data {
        for nibble in [byte >> 4, byte & 15] {
            if !trim || next > 2 || nibble != 0 {
                out[next] = digits[nibble as usize];
                next += 1;
            }
        }
    }
    if trim && next == 2 {
        out[next] = b'0';
        next += 1;
    }
    std::str::from_utf8(&out[..next]).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn check(vote: &impl Serialize, field: &str, suffix: &[u8]) {
        for named in [false, true] {
            let mut out = rmp_serde::Serializer::new(Vec::new());
            let mut expected = vec![if named { 0x82 } else { 0x92 }];
            if named {
                expected.push(0xa0 | field.len() as u8);
                expected.extend(field.bytes());
            }
            expected.extend([0xd9, 42]);
            expected.extend(b"0x000102030405060708090a0b0c0d0e0f10111213");
            if named {
                expected.extend(b"\xa3usd");
            }
            expected.extend(suffix);
            let got = if named {
                let mut out = out.with_struct_map();
                vote.serialize(&mut out).unwrap();
                out.into_inner()
            } else {
                vote.serialize(&mut out).unwrap();
                out.into_inner()
            };
            assert_eq!(got, expected);
        }
    }

    #[test]
    fn address_at_eight_and_unsigned_amount_at_zero() {
        assert_eq!(
            (
                offset_of!(DepositVote, user),
                offset_of!(DepositVote, usd),
                size_of::<DepositVote>()
            ),
            (8, 0, 32)
        );
        assert_eq!(
            (
                offset_of!(WithdrawalVote, destination),
                offset_of!(WithdrawalVote, usd),
                size_of::<WithdrawalVote>()
            ),
            (8, 0, 32)
        );
    }

    #[test]
    fn compact_and_named_vote_keys() {
        let address = || Address(std::array::from_fn(|i| i as u8));
        for (usd, suffix) in [
            (0, &[0][..]),
            (127, &[127]),
            (128, &[0xcc, 128]),
            (256, &[0xcd, 1, 0]),
            (u64::MAX, &[0xcf, 255, 255, 255, 255, 255, 255, 255, 255]),
        ] {
            check(
                &DepositVote {
                    user: address(),
                    usd,
                },
                "user",
                suffix,
            );
            check(
                &WithdrawalVote {
                    destination: address(),
                    usd,
                },
                "destination",
                suffix,
            );
        }
    }
}

use serde::Serialize;
use std::hint::black_box;
use votes::*;

fn encode<T: Serialize>(values: Vec<T>) {
    black_box(rmp_serde::to_vec_named(&values).unwrap());
}

fn main() {
    encode(vec![black_box(DepositVote {
        user: Address([0; 20]),
        usd: 0,
    })]);
    encode(vec![black_box(WithdrawalVote {
        destination: Address([0; 20]),
        usd: 0,
    })]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_vote_fields_and_amount_boundaries() {
        for (amount, suffix) in [
            (127, &[127][..]),
            (128, &[0xcc, 128]),
            (u64::MAX, &[0xcf, 255, 255, 255, 255, 255, 255, 255, 255]),
        ] {
            let deposit = DepositVote {
                user: Address([0; 20]),
                usd: amount,
            };
            let withdrawal = WithdrawalVote {
                destination: Address([0; 20]),
                usd: amount,
            };
            for (key, bytes) in [
                (&b"\xa4user"[..], rmp_serde::to_vec_named(&deposit).unwrap()),
                (
                    &b"\xabdestination"[..],
                    rmp_serde::to_vec_named(&withdrawal).unwrap(),
                ),
            ] {
                assert_eq!(
                    bytes,
                    [
                        &[0x82][..],
                        key,
                        b"\xd9\x2a0x0000000000000000000000000000000000000000\xa3usd",
                        suffix
                    ]
                    .concat()
                );
            }
        }
    }

    #[test]
    fn compact_votes_share_the_address_amount_sequence() {
        let deposit = DepositVote {
            user: Address([255; 20]),
            usd: 0,
        };
        let withdrawal = WithdrawalVote {
            destination: Address([255; 20]),
            usd: 0,
        };
        let expected = b"\x92\xd9\x2a0xffffffffffffffffffffffffffffffffffffffff\x00";
        assert_eq!(rmp_serde::to_vec(&deposit).unwrap(), expected);
        assert_eq!(rmp_serde::to_vec(&withdrawal).unwrap(), expected);
    }
}

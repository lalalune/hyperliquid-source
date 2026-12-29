// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use std::fmt;
include!("error.rs");

#[test]
fn all_seven_messages() {
    use ClientBlocksError::*;
    let invalid = InvalidRange {
        start_round: Round(7),
        end_round: Round(4),
    };
    let low = RoundTooSmall {
        start_round: Round(0),
        first_parent_round: Round(85),
    };
    let high = RoundTooLarge {
        end_round: Round(u64::MAX),
        max_round: Round(99),
    };
    for (err, expected) in [
        (PeerOnlyRequest, "Peer-only request"),
        (invalid, "invalid client block range: 7-4"),
        (RangeTooLarge, "too many client blocks requested"),
        (RateLimited, "rate limited"),
        (NoClientBlocks, "no client blocks to serve"),
        (low, "client block round too small: 0 <= 85"),
        (
            high,
            "client block round too large: 18446744073709551615 > 99",
        ),
    ] {
        assert_eq!(err.to_string(), expected);
    }
}

#[test]
fn error_from_writer_reaches_the_caller() {
    struct Closed;

    impl fmt::Write for Closed {
        fn write_str(&mut self, _: &str) -> fmt::Result {
            Err(fmt::Error)
        }
    }

    let error = ClientBlocksError::RoundTooLarge {
        end_round: Round(50),
        max_round: Round(5),
    };
    assert!(fmt::write(&mut Closed, format_args!("{error}")).is_err());
    assert!(
        fmt::write(
            &mut Closed,
            format_args!("{}", ClientBlocksError::RateLimited)
        )
        .is_err()
    );
}

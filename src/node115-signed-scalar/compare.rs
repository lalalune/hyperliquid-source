//! Standalone comparison with the downstream decoder to avoid a Cargo cycle.
//! Input rows from the RE-005 part-serialization-22 verifier.
mod claimed;
use bincode_fork::{standard, DecodeError as ForkError, DecoderImpl, SliceReader};
use claimed::{read_claimed_i64, ClaimError};
use node115_signed_scalar::{Cursor, DecodeError};
use std::io::{self, BufRead};

fn main() {
    let mut rows = 0;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut count: u64 = fields.next().unwrap().parse().unwrap();
        let limit = match fields.next().unwrap() {
            "-" => None,
            n => Some(n.parse().unwrap()),
        };
        let input: Vec<u8> = fields.map(|s| s.parse().unwrap()).collect();
        let config = limit.map_or(standard(), |n| standard().with_limit_bytes(n));
        let mut fork =
            DecoderImpl::with_initial_bytes_read(SliceReader::new(&input), config, count);
        let mut cursor = Cursor::new(&input);
        let result = read_claimed_i64(&mut cursor, &mut count, limit);
        let peer = fork.read_i64().map_err(|err| match err {
            ForkError::LimitExceeded => ClaimError::LimitExceeded,
            ForkError::UnexpectedEnd { additional } => {
                ClaimError::Scalar(DecodeError::Shortfall { additional })
            }
            ForkError::InvalidIntegerType { expected, found } => {
                ClaimError::Scalar(DecodeError::UnexpectedType {
                    expected: expected as u8,
                    actual: found as u8,
                })
            }
            other => panic!("{other:?}"),
        });
        assert_eq!(
            (result, count, cursor.remaining()),
            (peer, fork.bytes_read(), fork.reader().remaining()),
            "{line}"
        );
        let consumed = input.len() - cursor.remaining().len();
        print!("{count} {consumed} ");
        match result {
            Ok(n) => println!("ok {n}"),
            Err(ClaimError::LimitExceeded) => println!("limit"),
            Err(ClaimError::Scalar(DecodeError::Shortfall { additional })) => {
                println!("short {additional}")
            }
            Err(ClaimError::Scalar(DecodeError::UnexpectedType { expected, actual })) => {
                println!("type {expected} {actual}")
            }
        }
        rows += 1;
    }
    assert!(rows > 0);
}

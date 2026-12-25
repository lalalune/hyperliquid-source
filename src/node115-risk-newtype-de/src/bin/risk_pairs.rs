#![forbid(unsafe_code)]
//! Question-book readers using the #115 usize visitor and its tuple callers.
//! The original main.rs is pinned by the historical u64 comparison packet.
use serde::Deserialize;
use std::hint::black_box;

#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outcome(pub usize);

#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettledOutcome(pub usize);

#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Question(pub usize);

// The negative-integer Expected formatter reached from all three wrappers says usize.
// The first element of both pair readers goes through the same numeric visitor.
type QuestionPair = (usize, Question);
type OutcomePair = (usize, Outcome);

type De<'a> = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'a, [u8]>>;
type R<T> = Result<T, rmp_serde::decode::Error>;

fn retain_pairs() {
    black_box(
        <QuestionPair as Deserialize<'static>>::deserialize
            as fn(&'static mut De<'static>) -> R<QuestionPair>,
    );
    black_box(
        <OutcomePair as Deserialize<'static>>::deserialize
            as fn(&'static mut De<'static>) -> R<OutcomePair>,
    );
}

fn main() {
    retain_pairs();
    black_box(
        <Outcome as Deserialize<'static>>::deserialize
            as fn(&'static mut De<'static>) -> R<Outcome>,
    );
    black_box(
        <SettledOutcome as Deserialize<'static>>::deserialize
            as fn(&'static mut De<'static>) -> R<SettledOutcome>,
    );
    black_box(
        <Question as Deserialize<'static>>::deserialize
            as fn(&'static mut De<'static>) -> R<Question>,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmp_serde::{decode::Error, from_slice};

    #[test]
    fn expected_type_distinguishes_equal_width_visitors() {
        let negative = &[0xff];
        let message = "invalid value: integer `-1`, expected usize";
        assert_eq!(
            from_slice::<Question>(negative).unwrap_err().to_string(),
            message
        );
        assert_eq!(
            from_slice::<Outcome>(negative).unwrap_err().to_string(),
            message
        );
        assert_eq!(
            from_slice::<SettledOutcome>(negative)
                .unwrap_err()
                .to_string(),
            message
        );
        assert_eq!(
            from_slice::<u64>(negative).unwrap_err().to_string(),
            "invalid value: integer `-1`, expected u64"
        );
        for pair in [[0x92, 0xff, 1], [0x92, 1, 0xff]] {
            assert_eq!(
                from_slice::<QuestionPair>(&pair).unwrap_err().to_string(),
                message
            );
            assert_eq!(
                from_slice::<OutcomePair>(&pair).unwrap_err().to_string(),
                message
            );
        }
    }

    #[test]
    fn pair_order_and_length() {
        let mut pair = vec![0x92, 7, 0xcf];
        pair.extend(usize::MAX.to_be_bytes());
        assert_eq!(
            from_slice::<QuestionPair>(&pair).unwrap(),
            (7, Question(usize::MAX))
        );
        assert_eq!(
            from_slice::<OutcomePair>(&pair).unwrap(),
            (7, Outcome(usize::MAX))
        );
        pair.pop();
        assert!(matches!(
            from_slice::<OutcomePair>(&pair),
            Err(Error::InvalidDataRead(_))
        ));
        assert!(matches!(
            from_slice::<QuestionPair>(&[0x93, 7, 1, 2]),
            Err(Error::LengthMismatch(2))
        ));
        assert!(from_slice::<QuestionPair>(&[0x91, 7])
            .unwrap_err()
            .to_string()
            .contains("invalid length 1"));
    }
}

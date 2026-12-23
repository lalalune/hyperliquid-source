//! Logical projection of the two reductions at 0x5a090d0 and their consumers.
//! Input pairs are (record index, amount). Lookup returns the element +0x10 word.
use node115_gate_scaler::{ScaleError, checked_scale_gate};

type Side = Result<u64, u8>;

fn reduce(
    entries: &[(u64, u64)],
    records: &[(u8, u8)],
    lookup: &impl Fn(u64) -> Option<u64>,
    ceiling: bool,
) -> Result<Side, ScaleError> {
    let mut sum = 0u64;
    for &(index, amount) in entries {
        let Some(factor) = lookup(index) else {
            return Ok(Err(9));
        };
        let gate = checked_scale_gate(amount, factor, index, records, ceiling)?;
        if !gate.admitted {
            return Ok(Err(7));
        }
        // Conditional on normal return from the overflow diagnostic.
        sum = sum.saturating_add(gate.quotient);
    }
    Ok(Ok(sum))
}

fn ratio(
    first: &[(u64, u64)],
    second: &[(u64, u64)],
    records: &[(u8, u8)],
    lookup: impl Fn(u64) -> Option<u64>,
) -> Result<(Side, Side, Option<f64>), ScaleError> {
    let a = reduce(first, records, &lookup, true)?;
    let b = reduce(second, records, &lookup, false)?;
    let value = match (a, b) {
        (Ok(_), Ok(0)) => Some(1.0),
        (Ok(x), Ok(y)) => Some(x as f64 / y as f64),
        _ => None,
    };
    Ok((a, b, value))
}

#[test]
fn per_entry_rounding_and_index() {
    let entries = [(1, 1001), (1, 1001), (0, 101)];
    // 1001/1000 twice and 202/100 once. Rounding after summation differs.
    assert_eq!(
        ratio(&entries, &entries, &[(2, 2), (2, 3)], |i| Some(2 - i)),
        Ok((Ok(7), Ok(4), Some(1.75)))
    );
}

#[test]
fn zero_denominator_and_empty_inputs() {
    for (a, b, x, y, r) in [(0, 0, 0, 0, 1.), (999, 99, 10, 0, 1.), (0, 100, 0, 1, 0.)] {
        let first = [(0, a)];
        let second = [(0, b)];
        assert_eq!(
            ratio(
                &first[..usize::from(a != 0)],
                &second[..usize::from(b != 0)],
                &[(0, 0)],
                |_| Some(1)
            ),
            Ok((Ok(x), Ok(y), Some(r)))
        );
    }
}

#[test]
fn independent_errors_precede_default() {
    let edge = [(0, u64::MAX - 16)]; // 100*threshold - 1
    let missing = [(1, 10)];
    let run = |a: &[_], b: &[_]| ratio(a, b, &[(0, 0)], |i| (i == 0).then_some(1));
    assert_eq!(run(&edge, &missing), Ok((Err(7), Err(9), None)));
    assert_eq!(
        run(&missing, &edge),
        Ok((Err(9), Ok(u64::MAX / 100 - 1), None))
    );
    assert_eq!(run(&edge, &[]), Ok((Err(7), Ok(0), None)));
    assert_eq!(run(&[], &[(0, u64::MAX)]), Ok((Ok(0), Err(7), None)));
}

#[test]
fn unsigned_totals_and_saturation() {
    let term = u64::MAX / 100 - 1;
    let entries = [(0, term * 100); 101];
    assert_eq!(
        ratio(&entries, &entries[..100], &[(0, 0)], |_| Some(1)),
        Ok((Ok(u64::MAX), Ok(term * 100), Some(1.0)))
    );
}

#[test]
fn host_scale_error_is_separate() {
    assert_eq!(
        ratio(&[(0, 1)], &[], &[(2, 1)], |_| Some(1)),
        Err(ScaleError::Scale)
    );
}

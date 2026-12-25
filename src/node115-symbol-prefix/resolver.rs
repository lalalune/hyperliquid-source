//! Unqualified symbols on the normal allocation path of node #115.
//! Keep the original prefix independently buildable for its sealed corpus.
#[path = "lib.rs"]
mod prefix;
pub use prefix::{observe, DecimalRequest, PrefixObservation};

/// Resolve against a stable snapshot. The lookup returns token IDs in side
/// order for one outcome key, or None for a missing row. This collapses the
/// native presence check and subsequent read of the same immutable map.
pub fn resolve_unqualified(
    input: &[u8],
    lookup: impl FnOnce(u64) -> Option<[u64; 2]>,
) -> Option<u64> {
    match observe(input) {
        PrefixObservation::Rejected => None,
        PrefixObservation::Direct(id) => Some(id),
        PrefixObservation::NeedsAllocation(request) => {
            if input.strip_prefix(b"outcomeToken")? != request.decimal_bytes() {
                return None;
            }
            let side = request.parsed % 10;
            if side > 1 {
                return None;
            }
            let tokens = lookup(request.parsed / 10)?;
            Some(tokens[side as usize])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_metadata_for_shortcuts_and_noncanonical_or_invalid_sides() {
        for (input, expected) in [
            ("USDC", Some(0)),
            ("PURR", Some(1)),
            ("outcomeToken01", None),
            ("outcomeToken+10", None),
            ("outcomeToken12", None),
            ("outcomeToken18446744073709551616", None),
        ] {
            assert_eq!(
                resolve_unqualified(input.as_bytes(), |_| panic!("unexpected lookup")),
                expected
            );
        }
    }

    #[test]
    fn highest_pair_and_missing_key() {
        let snapshot = |key| (key == u64::MAX / 10).then_some([u64::MAX, 0]);
        assert_eq!(
            resolve_unqualified(b"outcomeToken18446744073709551610", snapshot),
            Some(u64::MAX)
        );
        assert_eq!(
            resolve_unqualified(b"outcomeToken18446744073709551611", snapshot),
            Some(0)
        );
        assert_eq!(resolve_unqualified(b"outcomeToken1", snapshot), None);
    }
}

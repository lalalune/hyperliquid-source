#![no_std]
#![forbid(unsafe_code)]
//! Direct-route precheck for the #115 display-name decision.

use node115_display_name_decision::{Decision, classify};

/// A key compared by the direct display-name handler.
pub type Key = [u8; 20];

/// Resolve the direct handler's prior rejection before applying the name rules.
///
/// `preferred` is the decoded result of 0x2a8ab70 (Some for tag 1).
/// `fallback` represents valid, unique source-to-destination rows in any order.
/// `rejected` must be sorted lexicographically. Neither key is resolved recursively.
/// As in [`classify`], the later empty-input gates are assumed to succeed.
pub fn classify_direct(
    length: u64,
    duplicate: bool,
    original: &Key,
    preferred: Option<&Key>,
    fallback: &[(Key, Key)],
    rejected: &[Key],
) -> Decision {
    let second = preferred.unwrap_or_else(|| {
        fallback
            .iter()
            .find(|(source, _)| source == original)
            .map_or(original, |(_, destination)| destination)
    });
    let prior = rejected.binary_search(original).is_ok() || rejected.binary_search(second).is_ok();
    classify(length, duplicate, prior)
}

#[cfg(test)]
mod tests {
    use super::classify_direct;
    use node115_display_name_decision::Path;

    #[test]
    fn direct_resolution_is_one_hop_and_preserves_original_check() {
        let a = [1; 20];
        let b = [2; 20];
        let c = [3; 20];
        let rows = [(b, c), (a, b)];
        let decide = |preferred, rejected: &[_]| {
            classify_direct(0, false, &a, preferred, &rows, rejected).path
        };
        assert_eq!(decide(None, &[c]), Path::Empty);
        assert_eq!(decide(None, &[b]), Path::PriorKeyRejection);
        assert_eq!(decide(Some(&c), &[b]), Path::Empty);
        assert_eq!(decide(Some(&c), &[a]), Path::PriorKeyRejection);
        assert_eq!(decide(Some(&c), &[c]), Path::PriorKeyRejection);
    }

    #[test]
    fn singleton_requires_every_key_byte() {
        let key = [0; 20];
        let other = [255; 20];
        for i in 0..20 {
            let mut near = key;
            near[i] = 1;
            let result = classify_direct(101, true, &key, None, &[(near, other)], &[other]);
            assert_eq!(result.path, Path::WrapperLimit);
        }
        let hit = classify_direct(101, true, &key, None, &[(key, other)], &[other]);
        assert_eq!(hit.path, Path::PriorKeyRejection);
    }
}

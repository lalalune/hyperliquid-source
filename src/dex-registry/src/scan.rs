//! Cross-DEX account scan at #115 0x2c774c0 and 0x560f890.
//! The field at +0x20 is only tested for zero. Callers supply its
//! interpretation and the two lookups whose concrete types are unresolved.

/// Check each paired row in PDI order, then the two global fallbacks.
/// The caller handles the length diagnostic. If it returns, #115 uses
/// the shorter length, including zero.
#[inline(always)]
pub fn any_account_entry<'a, P: 'a, H: 'a>(
    mut rows: std::iter::Zip<std::slice::Iter<'a, P>, std::slice::Iter<'a, H>>,
    mut house_hit: impl FnMut(&H) -> bool,
    mut perp_hit: impl FnMut(&P) -> bool,
    global_hit: impl FnOnce() -> bool,
    final_hit: impl FnOnce() -> bool,
) -> bool {
    // Keep the entry guard and bottom-of-loop test separate as in both
    // 384-byte bodies (0x2c7750d and 0x2c775aa in the first copy).
    if rows.len() > 0 {
        loop {
            let Some((perp, house)) = rows.next() else {
                break;
            };
            if house_hit(house) || perp_hit(perp) {
                return true;
            }
            if rows.len() == 0 {
                break;
            }
        }
    }
    global_hit() || final_hit()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn short_circuit_in_pair_order_then_fallbacks() {
        let events = RefCell::new(Vec::new());
        for (perps, houses, hit, expected) in [
            (2, 2, 3, "123"),
            (2, 2, 4, "1234"),
            (1, 2, 5, "125"),
            (2, 1, 6, "1256"),
            (0, 2, 0, "56"),
            (2, 0, 5, "5"),
        ] {
            let visit = |n: u8| {
                events.borrow_mut().push(b'0' + n);
                n == hit
            };
            let found = any_account_entry(
                [2, 4][..perps].iter().zip(&[1, 3][..houses]),
                |h| visit(*h),
                |p| visit(*p),
                || visit(5),
                || visit(6),
            );
            assert_eq!(found, hit != 0);
            assert_eq!(events.take(), expected.as_bytes());
        }
    }
}

/// Resolve a registry annotation key in the paired clearinghouse universe.
/// At #115 0x22b45c0 and 0x22b5990 a miss yields a row with an empty label.
pub fn annotation_label<T>(key: u64, pdi: crate::registry::Pdi, universe: &[(String, T)]) -> &str {
    if key / 10_000 != pdi.0 as u64 {
        return "";
    }
    universe
        .get((key % 10_000) as usize)
        .map_or("", |entry| entry.0.as_str())
}

/// Collapse each run of equal names, retaining its last supplied value
/// (#115 0x231ab80 and 0x2319d50). The caller supplies the sorted order.
#[inline]
pub fn dedup_labels<T>(rows: &mut Vec<(String, T)>) {
    rows.dedup_by(|later, first| {
        if later.0 != first.0 {
            return false;
        }
        std::mem::swap(later, first);
        true
    });
}

#[cfg(test)]
mod annotation_tests {
    use super::*;
    use crate::registry::Pdi;

    #[test]
    fn annotation_namespace_and_local_bounds() {
        let mut names = vec![("first".to_owned(), ()); 10_000];
        names[9999].0 = "last".into();
        assert_eq!(annotation_label(9999, Pdi(0), &names), "last");
        assert_eq!(annotation_label(10_000, Pdi(0), &names), "");
        assert_eq!(annotation_label(10_000, Pdi(1), &names), "first");
        assert_eq!(annotation_label(10_001, Pdi(1), &names[..1]), "");
        assert_eq!(annotation_label(u64::MAX, Pdi(0), &names), "");
    }

    #[test]
    fn keep_the_last_row_of_each_run_including_empty_labels() {
        let mut rows: Vec<_> = ["", "", "a", "a", "a", "ab", "z", "z"]
            .into_iter()
            .enumerate()
            .map(|(i, k)| (k.into(), i))
            .collect();
        dedup_labels(&mut rows);
        assert_eq!(
            rows,
            [
                ("".into(), 1),
                ("a".into(), 4),
                ("ab".into(), 5),
                ("z".into(), 7)
            ]
        );
    }
}

//! Candidate projection for the collector at #115 VA 0x2ee49a0.
use super::Row;

/// Adjacent keys delimit each interval. The last upper payload is inactive.
pub(super) fn project<'a>(entries: impl Iterator<Item = (u64, &'a [u8; 32])>) -> Vec<Row> {
    let mut entries = entries.peekable();
    let mut rows = Vec::with_capacity(entries.size_hint().0);
    while let Some((lower, value)) = entries.next() {
        let upper = entries.peek().map(|entry| entry.0);
        rows.push(Row {
            lower,
            upper: upper.unwrap_or_default(),
            tag: u64::from(upper.is_some()),
            word_10: i64::from_le_bytes(value[16..24].try_into().unwrap()),
            byte_18: value[24],
        });
    }
    rows
}

/// Convert a resolved ring (descriptor +8, +16, +24) into scan inputs.
/// The slice covers physical capacity. Unused slots are ignored. Accept
/// one capacity bias as at 0x2f06488. Invalid spans fail locally.
pub fn ring_rows(slots: &[[u8; 40]], head: usize, len: usize) -> Option<Vec<Row>> {
    if len == 0 {
        return Some(Vec::new());
    }
    let capacity = slots.len();
    let start = head.checked_sub(capacity).unwrap_or(head);
    if start >= capacity || len > capacity {
        return None;
    }
    let (prefix, tail) = slots.split_at(start);
    let entries = tail.iter().chain(prefix).take(len).map(|slot| {
        let key = u64::from_le_bytes(slot[..8].try_into().unwrap());
        (key, slot[8..].try_into().unwrap())
    });
    Some(project(entries))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_successor_and_final_unbounded_candidate() {
        let mut slots = [[0; 40]; 3];
        slots[0][..8].copy_from_slice(&1_000_000u64.to_le_bytes());
        slots[0][32] = 1;
        slots[1][31] = 128; // unused negative word
        slots[2][32] = 1;
        let rows = ring_rows(&slots, 5, 2).unwrap();
        assert_eq!(rows[0].upper, rows[1].lower);
        assert_eq!(rows[1].tag, 0);
        assert_eq!(crate::scan(&rows, -1_000_000, 0, 1, 0), Ok(Some(2.0)));
        assert!(ring_rows(&slots, 6, 1).is_none());
        assert!(ring_rows(&slots, 0, 4).is_none());
        assert!(ring_rows(&[], usize::MAX, 0).unwrap().is_empty());
    }
}

//! Hinted row collection for the #115 MessagePack map visitors.
use crate::l1_map::L1Map;

impl<K: Ord, V> L1Map<K, V> {
    /// Read the rows of a serialized map. The hint limits only the first
    /// allocation. Both map and sequence visitors keep reading until the
    /// decoder signals the end, then reject duplicate keys (0x596c600).
    #[inline]
    pub fn read_rows<E>(
        hint: Option<usize>,
        mut next: impl FnMut() -> Result<Option<(K, V)>, E>,
        error: impl FnOnce(&'static str) -> E,
    ) -> Result<Self, E> {
        let mut rows = rows_with_hint::<(K, V)>(hint);
        while let Some(row) = next()? {
            rows.push(row);
        }
        Self::from_unique_rows(rows).ok_or_else(|| error("duplicate key"))
    }
}

fn rows_with_hint<T>(hint: Option<usize>) -> Vec<T> {
    let bound = (1024 * 1024_usize)
        .checked_div(std::mem::size_of::<T>())
        .unwrap_or(0);
    Vec::with_capacity(hint.unwrap_or_default().min(bound))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_row_capacity_is_bounded_in_bytes() {
        // Vault visitor 0x596c600 reserves at most 14,563 rows of stride 72.
        type Row = ([u8; 20], [u64; 6]);
        assert_eq!(std::mem::size_of::<Row>(), 72);
        for (hint, expected) in [
            (None, 0),
            (Some(0), 0),
            (Some(14_562), 14_562),
            (Some(14_563), 14_563),
            (Some(14_564), 14_563),
            (Some(usize::MAX), 14_563),
        ] {
            assert_eq!(rows_with_hint::<Row>(hint).capacity(), expected);
        }
        assert_eq!(
            rows_with_hint::<(String, u64)>(Some(usize::MAX)).capacity(),
            32_768
        );
        assert_eq!(
            rows_with_hint::<()>(Some(usize::MAX)).capacity(),
            usize::MAX
        );
    }
}

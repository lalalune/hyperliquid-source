// Independent RE-002 model of the two words passed to the receipt builder.
#[repr(C)]
pub struct Row {
    opaque: [u64; 2],
    logs: usize,
    cumulative: u64,
    tail: u64,
}

#[no_mangle]
pub fn prefix(rows: &[Row], ordinal: usize, selected: &Row) -> (usize, u64) {
    let mut logs = 0;
    let mut prior = 0;
    for row in rows.iter().take(ordinal) {
        logs += row.logs;
        prior = row.cumulative;
    }
    (logs, selected.cumulative.saturating_sub(prior))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(logs: usize, cumulative: u64) -> Row {
        Row { opaque: [0; 2], logs, cumulative, tail: 0 }
    }

    #[test]
    fn bounds_and_borrow() {
        let rows = [row(3, 21_000), row(5, 48_000), row(9, 65_000)];
        assert_eq!(prefix(&[], 1, &rows[0]), (0, 21_000));
        assert_eq!(prefix(&rows, 0, &rows[0]), (0, 21_000));
        assert_eq!(prefix(&rows, 2, &rows[2]), (8, 17_000));
        assert_eq!(prefix(&rows, usize::MAX, &rows[1]), (17, 0));
        assert_eq!(prefix(&rows, 1, &rows[0]), (3, 0));
    }

    #[test]
    #[should_panic(expected = "attempt to add with overflow")]
    fn checked_logs() {
        prefix(&[row(usize::MAX, 0), row(1, 0)], 2, &row(0, 0));
    }
}

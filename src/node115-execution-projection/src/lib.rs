pub use node115_compact_five as compact_five;
pub use node115_execution_row_selector as row_selector;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reexports_project_and_select_cleanly() {
        let mut row = [0u8; compact_five::SOURCE_ROW_BYTES];
        row[compact_five::PROJECTION_START..compact_five::PROJECTION_START + 5]
            .copy_from_slice(&[1, 2, 3, 4, 5]);
        assert_eq!(compact_five::project_row(&row), [1, 2, 3, 4, 5]);
        let rows = [[0u8; 32], [1u8; 32]];
        assert_eq!(row_selector::select_32(&rows, |a, b| a.cmp(b) as i8), Some(1));
    }
}

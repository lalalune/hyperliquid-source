// Setup operation for initializing a selected account with a nonzero count.
// Keeping this operation in the same crate prevents IPO from specializing
// BTreeMap's vacant insertion to a constant zero default.
#[unsafe(no_mangle)]
pub fn seed_selected(counts: &mut L1Map<User, u64>, user: User, value: u64) -> Option<u64> {
    counts.insert(user, value)
}

#[cfg(test)]
mod seed_tests {
    use super::*;

    #[test]
    fn seed_nonzero_counts_in_each_layout() {
        let mut map = L1Map::default();
        for i in 0..70u8 {
            assert_eq!(seed_selected(&mut map, [i; 20], i as u64 + 1), None);
        }
        assert!(map.is_large());
        assert_eq!(seed_selected(&mut map, [4; 20], 23), Some(5));
        assert_eq!(map.get(&[4; 20]), Some(&23));
    }
}

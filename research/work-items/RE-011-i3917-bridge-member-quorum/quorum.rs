//! Bridge deposit member check at 0x41f7c40 in node #115.
use std::collections::BTreeSet;

pub type Addresses = BTreeSet<[u8; 20]>;

/// Voters arrive as a set built by the caller. The electorate reference
/// comes from the first word of the second argument.
#[no_mangle]
pub fn members(fraction: &f64, electorate: &&Addresses, voters: &Addresses) -> bool {
    if *fraction == 0.0 {
        return true;
    }
    let votes = voters
        .iter()
        .copied()
        .map(|address| electorate.contains(&address) as usize)
        .sum::<usize>();
    votes as f64 > *fraction * electorate.len() as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_bypasses_the_count_but_nan_does_not() {
        let empty = Addresses::new();
        assert!(members(&0.0, &&empty, &empty));
        assert!(members(&-0.0, &&empty, &empty));
        assert!(!members(&0.5, &&empty, &empty));
        let one = Addresses::from([[0; 20]]);
        assert!(!members(&f64::NAN, &&one, &one));
    }

    #[test]
    fn strict_threshold_uses_the_entire_electorate() {
        let electorate = Addresses::from([[0; 20], [1; 20], [2; 20], [3; 20]]);
        let mut voters = Addresses::from([[0; 20], [1; 20], [4; 20]]);
        assert!(!members(&0.5, &&electorate, &voters));
        assert!(members(&0.5f64.next_down(), &&electorate, &voters));
        voters.insert([2; 20]);
        assert!(members(&0.5, &&electorate, &voters));
        assert!(!members(&0.75, &&electorate, &voters));
    }

    #[test]
    fn traverse_multiple_nodes_and_compare_last_byte() {
        let address = |n| {
            let mut bytes = [0; 20];
            bytes[19] = n;
            bytes
        };
        let electorate = (0..128).map(address).collect();
        let mut voters = (64..=255).map(address).collect();
        assert!(!members(&0.5, &&electorate, &voters));
        voters.insert(address(0));
        assert!(members(&0.5, &&electorate, &voters));
    }
}

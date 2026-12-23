#![forbid(unsafe_code)]
use std::collections::BTreeSet;

type Key = [u8; 20];
type Members = BTreeSet<Key>;

#[inline(never)]
pub fn gate(fraction: &f64, eligible: &&Members, selected: &Members) -> bool {
    if *fraction == 0.0 {
        return true;
    }
    let hits = selected
        .iter()
        .map(|&key| usize::from(eligible.contains(&key)))
        .sum::<usize>();
    hits as f64 > *fraction * eligible.len() as f64
}

#[cfg(prune)]
#[inline(never)]
pub fn missing(eligible: &Members, selected: &Members) -> Vec<Key> {
    eligible
        .iter()
        .filter(|&&k| !selected.contains(&k))
        .copied()
        .collect()
}

fn main() {
    #[cfg(prune)]
    std::hint::black_box(missing as *const ());
    std::hint::black_box(gate as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_zero_and_unordered() {
        let empty = Members::new();
        for f in [0.0, -0.0] {
            assert!(gate(&f, &&empty, &empty));
        }
        for f in [f64::INFINITY, f64::NEG_INFINITY, f64::NAN, -1.0] {
            assert!(!gate(&f, &&empty, &empty));
        }
        let one = Members::from([[1; 20]]);
        assert!(gate(&f64::NEG_INFINITY, &&one, &empty));
        assert!(!gate(&f64::NAN, &&one, &one));
    }

    #[test]
    fn strict_threshold_and_final_byte() {
        let a = [0; 20];
        let mut b = a;
        b[19] = 1;
        let eligible = Members::from([a, [3; 20]]);
        let selected = Members::from([a, b]);
        assert!(!gate(&0.5, &&eligible, &selected));
        assert!(gate(&0.5_f64.next_down(), &&eligible, &selected));
        assert!(!gate(&1.0, &&eligible, &eligible));
        assert!(gate(&1.0_f64.next_down(), &&eligible, &eligible));
    }

    #[test]
    fn multilevel_trees() {
        let eligible = (0..200).map(|i| [i; 20]).collect();
        let selected = (100..=255).map(|i| [i; 20]).collect();
        assert!(!gate(&0.5, &&eligible, &selected));
        assert!(gate(&0.49, &&eligible, &selected));
    }
}

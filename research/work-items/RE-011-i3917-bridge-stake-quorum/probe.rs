//! The first quorum of a vote, on the stake of the voters, at 0x430a340.
use std::collections::{BTreeMap, BTreeSet};
use weight_map::{Address, Map};

/// The weights of the validators, and the part of their sum that the voters
/// must exceed.
#[repr(C)]
pub struct StakeQuorum {
    weights: Map<Address, u64>,
    part: f64,
}

/// A function of its own in the target too (0x4351890).
#[inline(never)]
fn checked_sum<'a>(mut weights: impl Iterator<Item = &'a u64>) -> Option<u64> {
    weights.try_fold(0_u64, |sum, &weight| sum.checked_add(weight))
}
fn total<'a>(rows: impl Iterator<Item = (&'a Address, &'a u64)>) -> Option<u64> {
    let mut total = 0_u64;
    for (_, &weight) in rows {
        total = total.checked_add(weight)?;
    }
    Some(total)
}

/// Both sums are made even if the first is refused.
#[inline(always)]
fn exceeds<'a>(
    voted: impl Iterator<Item = &'a u64>,
    rows: impl Iterator<Item = (&'a Address, &'a u64)>,
    part: &f64,
) -> bool {
    // The rows move into a variable before the first sum, and stay there.
    let mut rows = rows;
    match (checked_sum(voted), total(&mut rows)) {
        (Some(voted), Some(total)) => voted as f64 > total as f64 * part,
        _ => false,
    }
}

impl StakeQuorum {
    /// Voters without a weight add nothing. A sum above u64 refuses the vote.
    pub fn reached(&self, voters: &BTreeSet<Address>) -> bool {
        let voted = voters.iter().filter_map(|voter| self.weights.get(voter));
        exceeds(voted, self.weights.iter(), &self.part)
    }
}

type Reached = fn(&StakeQuorum, &BTreeSet<Address>) -> bool;
#[unsafe(no_mangle)]
pub static REACHED: Reached = StakeQuorum::reached;

/// A second user of the tree iterator. With it, the step stays a call
/// (0x37c4430), as in the target. It is not compared.
#[unsafe(no_mangle)]
pub fn each_weight(tree: &BTreeMap<Address, u64>, visit: fn(&Address, &u64)) {
    for (address, weight) in tree {
        visit(address, weight)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 136 rows of the interpreted function (RE-010-node115-vote-quorum-weight).
    const CASES: &str = include_str!("../RE-010-node115-vote-quorum-weight/cases.tsv");

    /// The names of the packet: a0, a1 and so on, and x for no validator.
    fn address(name: &str) -> Address {
        let first = match name.strip_prefix('a') {
            Some(n) => 0x10 * (n.parse::<u8>().unwrap() + 1),
            None => 5,
        };
        Address(std::array::from_fn(|i| if i == 0 { first } else { i as u8 }))
    }
    fn list(text: &str) -> impl Iterator<Item = &str> {
        text.split(',').filter(|item| *item != "none")
    }

    #[test]
    fn layout_matches_the_observed_offsets() {
        assert_eq!(std::mem::offset_of!(StakeQuorum, part), 0x20);
        assert_eq!(size_of::<(Address, u64)>(), 0x20);
    }

    #[test]
    fn all_interpreted_cases_agree() {
        let mut counts = [0; 2];
        for line in CASES.lines().skip(1) {
            let [_, form, _, weights, part, voters, expected] = line.split('\t').collect::<Vec<_>>()[..] else {
                panic!("{line}")
            };
            let rows = list(weights).map(|item| item.split_once('=').unwrap());
            let rows = rows.map(|(name, weight)| (address(name), weight.parse().unwrap()));
            let weights = if form.starts_with("tree") { Map::Tree(rows.collect()) } else { wrapped(rows, form) };
            let part = match part {
                "2/3" => 2.0 / 3.0,
                "nan" => f64::NAN,
                part => part.parse().unwrap(),
            };
            let reached = REACHED(&StakeQuorum { weights, part }, &list(voters).map(address).collect());
            assert_eq!(reached.to_string(), expected, "{line}");
            counts[reached as usize] += 1;
        }
        assert_eq!(counts, [88, 48]);
    }

    /// Rows in a ring that starts at its last place for the wrapped form.
    fn wrapped(rows: impl Iterator<Item = (Address, u64)>, form: &str) -> Map<Address, u64> {
        let mut rows: std::collections::VecDeque<_> = rows.collect();
        if form == "rows_wrapped" && rows.len() > 1 {
            let first = rows.pop_front().unwrap();
            let mut ring = std::collections::VecDeque::with_capacity(rows.len() + 1);
            ring.extend(rows);
            ring.push_front(first);
            assert!(!ring.as_slices().1.is_empty());
            return Map::Flat(ring);
        }
        Map::Flat(rows)
    }
}

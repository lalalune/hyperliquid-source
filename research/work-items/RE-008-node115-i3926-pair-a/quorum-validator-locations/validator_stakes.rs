// SPDX-License-Identifier: MIT
// RE-008 #3926. Model the two observed caller coordinates.
pub trait SatSum: Iterator<Item = usize> + Sized {
    #[track_caller]
    #[inline(never)]
    fn sat_sum(self) -> usize {
        let mut t = 0usize;
        for x in self {
            t = add(t, x);
        }
        t
    }
}
impl<I: Iterator<Item = usize>> SatSum for I {}

#[track_caller]
#[inline]
fn add(a: usize, b: usize) -> usize {
    let (x, carry) = a.overflowing_add(b);
    if carry { a.saturating_add(b) } else { x }
}

pub fn ext_weigh(stakes: &Stakes, validators: &BTreeSet<Key>) -> bool {
    fn total(stakes: &Stakes) -> usize {
        stakes.iter().map(|(_, v)| *v)
             .sat_sum()
    }
    let signed =
        Selected { keys: validators.iter(), stakes, _source: &validators }
             .sat_sum();
    signed as u128 * 3 > total(stakes) as u128 * 2
}

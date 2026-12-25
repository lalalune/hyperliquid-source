// SPDX-License-Identifier: MIT
/// 0x452aec0: the median of unsorted values, 0 for none, the floor of the mean of the two middle ones for an even count.
pub fn median(xs: &[u64]) -> u64 {
    let mut v = xs.to_vec();
    v.sort_by(Ord::cmp);
    let n = v.len();
    if n == 0 {
        return 0;
    }
    if n % 2 == 1 {
        v[n / 2]
    } else {
        let b = v[n / 2];
        match v.get(n / 2 - 1) {
            Some(&a) => a.midpoint(b),
            None => 0,
        }
    }
}

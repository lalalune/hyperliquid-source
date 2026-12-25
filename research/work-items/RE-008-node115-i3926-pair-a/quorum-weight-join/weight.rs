// SPDX-License-Identifier: MIT
// RE-008 #3926. Normal stable-map value path for #115 0x4d3e1a0.
#[inline(never)]
pub fn ext_weigh(
    weights: &L1Map<Address, usize>,
    voters: &std::collections::BTreeSet<Address>,
) -> bool {
    let selected = voters
        .iter()
        .map(|k| {
            weights.get(k).copied().unwrap_or_else(|| {
                std::hint::black_box(&voters);
                0
            })
        })
        .sat_sum();
    let total = weights.iter().map(|(_, stake)| *stake).sat_sum();
    3 * selected as u128 > 2 * total as u128
}

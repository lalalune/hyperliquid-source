use node115_limb_add_family::add_with_carry;

/// Decision at the three #115 carry consumers (e.g. 0x2a1e783..0x2a1e82d).
/// Limbs are least significant first. The scratch sum wraps even when the
/// comparison threshold saturates. True selects the unsigned JAE successor.
pub fn meets_selected_sum(
    scratch: &mut [u64; 4],
    selector: u128,
    if_nonzero: [u64; 4],
    if_zero: [u64; 4],
    candidate: [u64; 4],
) -> bool {
    let right = if selector == 0 { if_zero } else { if_nonzero };
    let sum = add_with_carry(scratch, right);
    let threshold = if sum.carry == 0 {
        sum.words
    } else {
        [u64::MAX; 4]
    };
    candidate.iter().rev().ge(threshold.iter().rev())
}

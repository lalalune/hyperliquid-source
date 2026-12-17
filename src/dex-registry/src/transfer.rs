//! Submit-side clearinghouse checks at node #115 0x2c350f5..0x2c3536b.
//! Only the branch following the token lookup is covered. On success
//! the quotient is the amount for the destination limit check.

use crate::Address;

/// Projected fields of a 0x510-byte clearinghouse.
#[derive(Clone, Copy)]
pub struct TransferHouse {
    /// Word at +0x58.
    pub token: u64,
    /// Signed word at +0x378. The minimum value bypasses the mode guard.
    pub kind: i64,
}

/// Both indices are optional. A present source takes precedence when
/// the amount is not divisible by 100. The address predicate at 0x421a680
/// runs only for a present destination after both token checks.
pub fn transfer_amount(
    houses: &[TransferHouse],
    endpoints: [Option<usize>; 2],
    token: u64,
    amount: u64,
    mode: bool,
    destination: &Address,
    blocked: impl FnOnce(&Address) -> bool,
) -> Result<u64, u16> {
    let aligned = amount % 100 == 0;
    for index in endpoints.into_iter().flatten() {
        let house = houses.get(index).ok_or(0x156u16).unwrap();
        if mode && house.kind != i64::MIN {
            return Err(0x171);
        }
        if house.token != token {
            return Err(0xfa);
        }
        if !aligned {
            return Err(0x171);
        }
    }
    if endpoints[1].is_some() && blocked(destination) {
        return Err(0x171);
    }
    Ok(amount / 100)
}

#[cfg(test)]
mod tests {
    use super::*;
    const KEY: Address = [3; 20];
    const HOUSES: [TransferHouse; 2] = [
        TransferHouse {
            token: 7,
            kind: i64::MIN,
        },
        TransferHouse { token: 8, kind: 1 },
    ];

    // 0x2c350f5..0x2c35161 and 0x2c3530b. The packet verifier reads
    // these constants from the pinned ELF and checks the integer bounds.
    #[test]
    fn caller_arithmetic_across_binary_and_decimal_boundaries() {
        for bit in 0..64 {
            let base = 1u64 << bit;
            for n in (base.saturating_sub(100))..=base + 100 {
                let hi = ((n >> 2) as u128 * 0x28f5_c28f_5c28_f5c3) >> 64;
                let quotient = hi as u64 >> 2;
                let rotated = n.wrapping_mul(0x8f5c_28f5_c28f_5c29).rotate_right(2);
                let aligned = rotated < 0x028f_5c28_f5c2_8f5d;
                let actual =
                    transfer_amount(&HOUSES, [None, Some(0)], 7, n, false, &KEY, |_| false);
                assert_eq!(actual, if aligned { Ok(quotient) } else { Err(0x171) });
                assert_eq!(
                    transfer_amount(&[], [None, None], 7, n, false, &KEY, |_| unreachable!()),
                    Ok(quotient)
                );
            }
        }
    }

    #[test]
    fn remainder_selects_one_house_and_preserves_error_precedence() {
        for (ends, mode, expected) in [
            ([None, None], false, Ok(1)),
            ([Some(0), Some(99)], false, Err(0x171)),
            ([None, Some(1)], false, Err(0xfa)),
            ([Some(1), None], true, Err(0x171)),
            ([Some(1), Some(0)], false, Err(0xfa)),
        ] {
            assert_eq!(
                transfer_amount(&HOUSES, ends, 7, 199, mode, &KEY, |_| unreachable!()),
                expected
            );
        }
    }

    #[test]
    fn aligned_checks_both_then_address_even_for_same_house() {
        for (ends, expected) in [
            ([Some(0), Some(1)], Err(0xfa)),
            ([Some(1), Some(0)], Err(0xfa)),
            ([Some(0), None], Ok(2)),
        ] {
            assert_eq!(
                transfer_amount(&HOUSES, ends, 7, 200, false, &KEY, |_| unreachable!()),
                expected
            );
        }
        let ends = [Some(0), Some(0)];
        assert_eq!(
            transfer_amount(&HOUSES, ends, 7, 200, true, &KEY, |key| *key == KEY),
            Err(0x171)
        );
        assert_eq!(
            transfer_amount(&HOUSES, ends, 7, 200, true, &KEY, |_| false),
            Ok(2)
        );
    }

    #[test]
    fn amount_boundaries() {
        let check =
            |amount| transfer_amount(&HOUSES, [None, Some(0)], 7, amount, false, &KEY, |_| false);
        for amount in [0, 100, 200, 18_446_744_073_709_551_600] {
            assert_eq!(check(amount), Ok(amount / 100));
        }
        for amount in [1, 99, 101, u64::MAX] {
            assert_eq!(check(amount), Err(0x171));
        }
    }

    #[test]
    #[should_panic(expected = "342")]
    fn present_index_requires_storage() {
        let _ = transfer_amount(&[], [Some(0), None], 7, 1, false, &KEY, |_| false);
    }
}

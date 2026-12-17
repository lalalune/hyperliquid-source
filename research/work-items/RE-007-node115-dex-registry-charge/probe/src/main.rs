//! Static caller projection for Node #115, VA 0x2c69b70. No node execution.
#![forbid(unsafe_code)]
mod clearinghouses;
use std::mem::MaybeUninit;
use support::*;
#[repr(C)]
pub struct St {
    pub pad: [u64; 248],
    pub chs: Vec<Ch>,
    pub ctx: u64,
    pub gap: [u64; 49],
    pub accounts: Vec<(User, [u64; 6])>,
}
#[inline(never)]
fn lookup<'a>(accounts: &'a mut Vec<(User, [u64; 6])>, key: &User) -> Option<&'a mut [u64; 6]> {
    std::hint::black_box(accounts)
        .iter_mut()
        .find(|r| &r.0 == key)
        .map(|r| &mut r.1)
}
#[inline(never)]
pub fn charge(
    st: &mut St,
    user: &mut User,
    units: u64,
    other: Option<User>,
) -> Result<(), L1Error> {
    let ch = clearinghouses::first(&mut st.chs);
    let key = other.unwrap_or(*user);
    let account = lookup(&mut st.accounts, &key).ok_or(L1Error::Missing)?;
    // Overflow writes only the tag. Never read the payload on this path.
    let amount = units
        .checked_mul(500)
        .ok_or(L1Error::Amt(MaybeUninit::uninit()))?;
    if !(amount < 922337203685477580) {
        return Err(L1Error::Amt(MaybeUninit::new(amount)));
    }
    if balance(ch, &mut { *user }) < amount {
        drop(L1Error::<String>::Insufficient);
        return Err(L1Error::Rejected);
    }
    debit(ch, user, amount);
    post(ch, 0, amount, &mut st.ctx);
    // Separate carry handling reproduces both selects at +0x14f and +0x153.
    let (sum, overflow) = account[5].overflowing_add(units);
    account[5] = if overflow {
        account[5].saturating_add(units)
    } else {
        sum
    };
    Ok(())
}
fn main() {
    std::hint::black_box(
        charge as fn(&mut St, &mut User, u64, Option<User>) -> Result<(), L1Error>,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(balance: u64) -> St {
        St {
            pad: [0; 248],
            chs: vec![Ch([balance; 162])],
            ctx: 0,
            gap: [0; 49],
            accounts: vec![([1; 20], [0; 6]), ([2; 20], [0; 6])],
        }
    }

    #[test]
    fn lookup_precedes_multiply_and_rejection_preserves_counter() {
        let mut st = fixture(499);
        let mut payer = [1; 20];
        assert!(matches!(
            charge(&mut st, &mut payer, u64::MAX, Some([3; 20])),
            Err(L1Error::Missing)
        ));
        assert!(matches!(
            charge(&mut st, &mut payer, 1, None),
            Err(L1Error::Rejected)
        ));
        assert_eq!(st.accounts[0].1[5], 0);
    }

    #[test]
    fn equal_balance_and_override_credit_unscaled_units() {
        let mut st = fixture(500);
        let mut payer = [1; 20];
        charge(&mut st, &mut payer, 1, Some([2; 20])).unwrap();
        assert_eq!(st.accounts[1].1[5], 1);
        assert_eq!(st.accounts[0].1[5], 0);
        st.accounts[0].1[5] = u64::MAX;
        charge(&mut st, &mut payer, 1, None).unwrap();
        assert_eq!(st.accounts[0].1[5], u64::MAX);
    }

    #[test]
    fn last_accepted_product_and_overflow() {
        let mut st = fixture(u64::MAX);
        let mut payer = [1; 20];
        let last = 1_844_674_407_370_955;
        charge(&mut st, &mut payer, last, None).unwrap();
        for n in [last + 1, u64::MAX / 500, u64::MAX / 500 + 1] {
            assert!(matches!(
                charge(&mut st, &mut payer, n, None),
                Err(L1Error::Amt(_))
            ));
        }
        assert_eq!(st.accounts[0].1[5], last);
    }

    #[test]
    #[should_panic(expected = "NoCh")]
    fn empty_ch_panics_before_lookup() {
        let mut st = fixture(0);
        st.chs.clear();
        let _ = charge(&mut st, &mut [3; 20], 0, None);
    }
}

//! Static projection of the two-limit check at node #115 VA 0x2c03530.
#![forbid(unsafe_code)]
mod clearinghouses;
use std::hint::black_box;
use std::sync::LazyLock;
use support::*;
static DEFAULT: LazyLock<Account> = LazyLock::new(|| black_box([0; 15]));
#[inline(never)]
fn lookup(users: &Vec<(User, Account)>, key: User) -> Option<&Account> {
    black_box(users).iter().find(|x| x.0 == key).map(|x| &x.1)
}
#[inline(always)]
fn units(x: u64) -> f64 {
    x as f64 / 1e6
}
#[inline(always)]
fn key(x: f64) -> u64 {
    x.to_bits() ^ (1 << 63)
}
#[inline(never)]
pub fn check(
    chs: &[Ch],
    present: usize,
    from: usize,
    to: Option<usize>,
    user: User,
    amount: u64,
) -> Result<(), L1Error> {
    let Some(pdi) = to else { return Ok(()) };
    if present != 0 && from == pdi {
        return Ok(());
    }
    let ch = clearinghouses::get(chs, pdi);
    if ch.kind != i64::MIN {
        let first = ch.first;
        let second = ch.second;
        let used = ch.used.max(0) as u64;
        let total = amount.wrapping_add(used);
        let account = lookup(&ch.users, user).unwrap_or(&DEFAULT);
        let gap = shortfall(account, &ch.prices, ch);
        if total > first {
            let a = if first > used {
                units(first - used)
            } else {
                0.0
            };
            if gap == 0 {
                return Err(L1Error::Limit(a));
            }
            if total > second || amount > gap {
                let b = if second > used {
                    units(second - used)
                } else {
                    0.0
                };
                let c = gap as i64 as f64 / 1e6;
                return Err(L1Error::Limit({
                    let m = if key(b) < key(c) { b } else { c };
                    if key(a) < key(m) {
                        m
                    } else {
                        a
                    }
                }));
            }
        }
    }
    Ok(())
}
fn main() {
    let (chs, present, from, to, user, amount) = black_box((&[][..], 0, 0, None, [0; 20], 0));
    let _ = black_box(check(chs, present, from, to, user, amount));
}

#[cfg(test)]
mod tests {
    use super::*;
    const KEY: User = [1; 20];

    fn fixture(used: i64, gap: u64) -> Ch {
        Ch {
            head: [0; 12],
            users: vec![(KEY, [gap; 15])],
            gap: [0; 26],
            prices: [0; 70],
            kind: 0,
            pad: [0; 33],
            first: 10,
            second: 20,
            skip: [0; 2],
            used,
            tail: [0; 12],
        }
    }

    fn result(ch: Ch, amount: u64) -> Option<f64> {
        match check(&[ch], 0, 0, Some(0), KEY, amount) {
            Ok(()) => None,
            Err(L1Error::Limit(value)) => Some(value),
            Err(other) => panic!("{other:?}"),
        }
    }

    #[test]
    fn bypasses_before_and_after_access() {
        assert!(check(&[], 0, 0, None, KEY, 99).is_ok());
        assert!(check(&[], 1, 7, Some(7), KEY, 99).is_ok());
        let mut ch = fixture(0, 0);
        ch.kind = i64::MIN;
        assert_eq!(result(ch, 99), None);
    }

    #[test]
    #[should_panic(expected = "NoCh")]
    fn distinct_destination_out_of_range() {
        let _ = check(&[], 1, 0, Some(1), KEY, 0);
    }

    #[test]
    fn strict_thresholds_and_clamped_usage() {
        assert_eq!(result(fixture(-3, 0), 10), None);
        assert_eq!(result(fixture(-3, 0), 11), Some(0.000010));
        assert_eq!(result(fixture(4, 16), 16), None);
        assert_eq!(result(fixture(4, 16), 17), Some(0.000016));
        assert_eq!(result(fixture(4, 15), 16), Some(0.000015));
        assert_eq!(result(fixture(4, 1), 7), Some(0.000006));
        assert_eq!(result(fixture(21, 1), 1), Some(0.0));
    }

    #[test]
    fn missing_key_uses_default_and_sum_wraps() {
        assert!(matches!(
            check(&[fixture(5, 15)], 1, 1, Some(0), [2; 20], 6),
            Err(L1Error::Limit(0.000005))
        ));
        assert_eq!(result(fixture(1, 0), u64::MAX), None);
    }
}

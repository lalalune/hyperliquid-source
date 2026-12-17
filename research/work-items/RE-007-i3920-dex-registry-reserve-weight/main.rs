//! RE-007 #3920. Two projections of the reserve-weight step on node 115.
//! The mutable key temporaries retain independent 20-byte argument copies.
#![forbid(unsafe_code)]
use std::mem::MaybeUninit;
use support::*;
#[repr(C)]
pub struct Account {
    pub prefix: [u64; 5],
    pub reserved: u64,
}
#[repr(C)]
pub struct State<const N: usize> {
    pub prefix: [u8; N],
    pub houses: Vec<House>,
    pub ctx: u64,
    pub gap: [u8; 0x188],
    pub accounts: Vec<(User, Account)>,
}
#[inline(never)]
fn lookup<'a>(accounts: &'a mut Vec<(User, Account)>, user: &mut User) -> Option<&'a mut Account> {
    std::hint::black_box((&mut *accounts, &mut *user));
    accounts.iter_mut().find(|x| x.0 == *user).map(|x| &mut x.1)
}
#[inline(never)]
pub fn reserve<const N: usize>(
    s: &mut State<N>,
    mut user: User,
    amount: u64,
    other: &Option<User>,
) -> Result<(), Error> {
    let h = clearinghouses::first(&mut s.houses);
    let mut who = *other.as_ref().unwrap_or(&user);
    let a = lookup(&mut s.accounts, &mut who).ok_or(Error::Unknown)?;
    // Multiplication overflow writes only a tag. Never read an absent payload.
    let cost = amount
        .checked_mul(500)
        .ok_or(Error::Limit(MaybeUninit::uninit()))?;
    if !(cost < 922337203685477580) {
        return Err(Error::Limit(MaybeUninit::new(cost)));
    }
    if balance(h, &mut { user }) < cost {
        drop(Error::Balance);
        return Err(Error::Insufficient);
    }
    debit(h, &mut user, cost);
    settle(h, 0, cost, &mut s.ctx);
    // The explicit fallback preserves the two conditional moves at +0x14f.
    let (sum, overflow) = a.reserved.overflowing_add(amount);
    a.reserved = if overflow {
        a.reserved.saturating_add(amount)
    } else {
        sum
    };
    Ok(())
}
pub type Handler<const N: usize> = fn(&mut State<N>, User, u64, &Option<User>) -> Result<(), Error>;
pub static ST: Handler<0x7c0> = reserve;
pub static ST2: Handler<0x1330> = reserve;
fn main() {
    std::hint::black_box((ST, ST2));
}

#[path = "l1/src/dex_registry/clearinghouses.rs"]
mod clearinghouses;

#[cfg(test)]
mod tests {
    use super::*;
    const KEY: User = [1; 20];
    const ALT: User = [2; 20];

    fn check<const N: usize>(call: Handler<N>) {
        let mut s = State {
            prefix: [0; N],
            houses: vec![House([0; 162])],
            ctx: 0,
            gap: [0; 0x188],
            accounts: vec![(
                ALT,
                Account {
                    prefix: [0; 5],
                    reserved: 3,
                },
            )],
        };
        // Lookup precedes multiplication, even on an overflowing input.
        assert!(matches!(
            call(&mut s, KEY, u64::MAX, &None),
            Err(Error::Unknown)
        ));
        let alt = Some(ALT);
        for amount in [u64::MAX / 500 + 1, 922337203685477580 / 500 + 1] {
            assert!(matches!(
                call(&mut s, KEY, amount, &alt),
                Err(Error::Limit(_))
            ));
        }
        s.houses[0].0[0] = 499;
        assert!(matches!(
            call(&mut s, KEY, 1, &alt),
            Err(Error::Insufficient)
        ));
        assert_eq!(s.accounts[0].1.reserved, 3);
        s.houses[0].0[0] = 500;
        call(&mut s, KEY, 1, &alt).unwrap();
        assert_eq!(s.accounts[0].1.reserved, 4);
        s.accounts[0].1.reserved = u64::MAX;
        call(&mut s, ALT, 1, &None).unwrap();
        assert_eq!(s.accounts[0].1.reserved, u64::MAX);
        s.houses.clear();
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            call(&mut s, KEY, 0, &None)
        }))
        .is_err());
    }
    #[test]
    fn st() {
        check(ST);
    }
    #[test]
    fn st2() {
        check(ST2);
    }
}

//! Stake gate of an account with an optional additional category (0..3, 4 = none), #115 `0x2c59480`, `0x55cf5d0` and `0x55cfa30`.
use crate::state::{Address, Ntl, State, Wei};

/// Selected failures; `First` and `Last` stand for the rest of the range, which puts success at 0x1a2. The owned variants fix the size and the drop glue.
#[repr(u16)]
pub enum Error {
    First = 0,
    Boxed(Box<dyn Fn()>) = 0x3d,
    Owned(String, String, Vec<u128>) = 0xf0,
    SubAccount = 0x118,
    Volume = 0x119,
    Stake = 0x11a,
    Text(String) = 0x160,
    Last([u16; 3], [u128; 6]) = 0x1a1,
}
const _: () = assert!(size_of::<Result<(), Error>>() == 112);

/// Stake demanded for one of the four categories of holdings.
#[inline(never)]
pub fn demand<const GAP: usize>(state: &State<GAP>, user: &Address, category: usize, additional: u8, flag: bool) -> Result<Wei, Error> {
    std::hint::black_box((state.staking[0], user, category, additional, flag));
    std::hint::black_box(Ok(Wei(1)))
}

/// Counter over the four categories. With the captured references it has the memory order that `0x235a050` reads.
struct Categories {
    front: usize,
    back: usize,
}
struct Env<'a, const GAP: usize> {
    additional: &'a u8,
    state: &'a State<GAP>,
    user: &'a Address,
    flag: &'a bool,
}
struct Demands<'a, const GAP: usize> {
    counter: Categories,
    env: Env<'a, GAP>,
}
impl<const GAP: usize> Iterator for Demands<'_, GAP> {
    type Item = Result<Wei, Error>;
    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = if self.counter.front + self.counter.back >= 4 { 0 } else { 4 - self.counter.front - self.counter.back };
        (left, Some(left))
    }
    fn next(&mut self) -> Option<Self::Item> {
        if self.counter.front + self.counter.back >= 4 {
            return None;
        }
        let category = self.counter.front;
        self.counter.front += 1;
        Some(demand(self.env.state, self.env.user, category, *self.env.additional, *self.env.flag))
    }
}

/// All demands are collected before the first addition.
#[cfg_attr(ra, inline(always))]
#[cfg_attr(ri, inline)]
pub fn required<const GAP: usize>(state: &State<GAP>, user: Address, additional: u8, flag: bool) -> Result<Vec<Wei>, Error> {
    Demands { counter: Categories { front: 0, back: 0 }, env: Env { additional: &additional, state, user: &user, flag: &flag } }.collect()
}

#[inline(always)]
fn stake_gate<const GAP: usize>(state: &State<GAP>, user: Address, additional: u8) -> Result<(), Error> {
    if additional != 4 {
        if state.has_owner(user) {
            return Err(Error::SubAccount);
        }
        if state.volume_with_sub_accounts(user) > Ntl(2_000_000_000) {
            return Err(Error::Volume);
        }
    }
    let required: Wei = required(state, user, additional, false)?.into_iter().sum();
    if !outside::free_balance(&state.staking, &user, false).is_some_and(|free| free >= required.0) {
        return Err(Error::Stake);
    }
    Ok(())
}

#[inline(never)]
pub fn gate_compact(state: &State<0>, user: Address, additional: u8) -> Result<(), Error> {
    stake_gate(state, user, additional)
}
#[inline(never)]
pub fn gate_extended(state: &State<0x16e>, user: Address, additional: u8) -> Result<(), Error> {
    stake_gate(state, user, additional)
}

//! 0x420fe10: the gas auctions of the priority slots.
use ext::{gas_auction, Clock, Error, GasAuction};
use std::net::Ipv4Addr;
use std::num::NonZeroUsize;

#[derive(Clone)]
#[repr(C)]
pub struct Slot {
    auction: GasAuction,
    winner: Option<Ipv4Addr>,
    previous: Option<Ipv4Addr>,
}
#[inline(never)]
pub fn priority_slots(count: NonZeroUsize, now: &Clock, secs: u64, initial: Option<u64>, token: u64, ratio: u64, min_gas: u64) -> Result<Vec<Slot>, Error> {
    let count = count.get();
    if count > 100 {
        return Err(Error::OutOfRange);
    }
    let auction = gas_auction(now, secs, initial, token, ratio, min_gas)?;
    Ok((0..count).map(|_| Slot { auction: auction.clone(), winner: None, previous: None }).collect())
}

pub fn anchor() {
    ext::keep(priority_slots as fn(NonZeroUsize, &Clock, u64, Option<u64>, u64, u64, u64) -> Result<Vec<Slot>, Error>);
}

//! Volume and fee writer of a perpetual fill, #115 `0x44896f0`.
use crate::ledger::{Address, Fee, FeeTracker, Token};
use crate::wei::{Ntl, Wei};
use chrono::{NaiveDate, NaiveDateTime};
use indexmap::IndexMap;
use node115_base::l1_map::L1Map;
use std::collections::BTreeSet;
use std::mem::offset_of;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Side {
    First,
    Second,
}

/// One party of a fill.
#[repr(C)]
pub struct Party {
    before: [u64; 6],
    fee: Option<Fee>,
    between: [u64; 10],
    user: Address,
    after: [u32; 5],
}
#[repr(C)]
pub struct Fill {
    parties: (Party, Party),
    gap: u64,
    asset: u64,
    px: u64,
    ntl: Ntl,
    time: u64,
    date: NaiveDate,
    more: [u8; 8],
    aggressor: Side,
}
const _: () = {
    assert!(size_of::<Party>() == 0x120 && offset_of!(Party, fee) == 0x30 && offset_of!(Party, user) == 0xf8);
    assert!(offset_of!(Fill, asset) == 0x248 && offset_of!(Fill, ntl) == 0x258 && offset_of!(Fill, date) == 0x268 && offset_of!(Fill, aggressor) == 0x274);
};
impl Fill {
    #[inline]
    fn party(&self, side: Side) -> &Party {
        match side {
            Side::First => &self.parties.0,
            Side::Second => &self.parties.1,
        }
    }
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Day {
    first: Ntl,
    second: Ntl,
}
/// The dex keeps other values per date than its users: the node has a second copy of the window code for them.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct DexDay {
    volume: Ntl,
    fee_volume: Ntl,
}
/// Row of a user in a dex.
#[derive(Default)]
#[repr(C)]
pub struct UserRow {
    positions: L1Map<u64, u64>,
    margin: Ntl,
    daily: L1Map<NaiveDate, Day>,
    other: u64,
    volume: Ntl,
    fee_volume: Ntl,
    scaled_volume: Ntl,
    updated: NaiveDateTime,
}
const _: () = assert!(offset_of!(UserRow, margin) == 0x20 && offset_of!(UserRow, daily) == 0x28 && offset_of!(UserRow, volume) == 0x50);

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Growth {
    Tenth,
    Full,
    Other,
    Off,
}
#[derive(Clone, Copy)]
pub struct Rate {
    factor: f64,
    growth: Growth,
}
#[derive(Clone, Copy)]
pub struct Scale {
    rate: Rate,
    since: NaiveDateTime,
}
#[repr(C)]
pub struct Deployer {
    name: String,
    before: [u64; 6],
    scales: IndexMap<u64, Scale>,
    fixed: Option<Option<String>>,
}
#[repr(C)]
pub struct Dex {
    before: [u64; 11],
    token: Token,
    users: IndexMap<Address, UserRow>,
    gap: [u64; 13],
    watched: BTreeSet<Address>,
    gap2: [u64; 58],
    daily: L1Map<NaiveDate, DexDay>,
    gap3: [u64; 12],
    deployer: Option<Deployer>,
    gap4: [u64; 24],
    rate: f64,
}
const _: () = {
    assert!(offset_of!(Dex, token) == 0x58 && offset_of!(Dex, users) == 0x60 && offset_of!(Dex, watched) == 0x110);
    assert!(offset_of!(Dex, daily) == 0x2f8 && offset_of!(Dex, deployer) == 0x378 && offset_of!(Dex, rate) == 0x4e0);
    assert!(offset_of!(Deployer, scales) == 0x48 && offset_of!(Deployer, fixed) == 0x90 && size_of::<Option<Deployer>>() == size_of::<Deployer>());
};

/// Second users of the maps, a build condition.
pub fn remove(users: &mut IndexMap<Address, UserRow>, user: &Address, scales: &mut IndexMap<u64, Scale>, asset: u64) -> bool {
    users.swap_remove(user).is_some() | scales.swap_remove(&asset).is_some()
}
pub fn watch(set: &mut BTreeSet<Address>, user: Address) -> bool {
    set.insert(user) && set.remove(&Address([0; 20]))
}

impl Dex {
    /// Factor and growth mode of an asset of a deployed dex.
    fn growth(&self, asset: u64) -> Option<(Growth, f64)> {
        let Some(deployer) = &self.deployer else { return None };
        Some(if deployer.fixed.is_some() {
            (Growth::Tenth, 5.0)
        } else {
            match deployer.scales.get(&asset) {
                Some(row) => (row.rate.growth, row.rate.factor),
                None => (Growth::Full, 1.0),
            }
        })
    }

    /// Changes the row of a user and keeps the set of users with a margin up to date.
    fn change(&mut self, at: &Address, user: Address, f: impl FnOnce(&mut UserRow)) {
        let row = self.users.entry(*at).or_default();
        let before = row.margin == Ntl(0);
        f(row);
        let after = row.margin == Ntl(0);
        if !before {
            if after {
                self.watched.remove(&user);
            }
        } else if !after {
            self.watched.insert(user);
        }
    }

    #[inline(never)]
    pub fn book(&mut self, fill: &Fill, side: Side, fees: &mut FeeTracker) {
        let asset = fill.asset;
        let ntl = fill.ntl;
        let date = fill.date;
        let party = fill.party(side);
        let user = party.user;
        let (counted, scaled) = match self.growth(asset) {
            None => (1.0, 0.0),
            Some((growth, factor)) => {
                let scaled = if growth == Growth::Off { 0.0 } else { factor.min(1.0) };
                if growth == Growth::Tenth { (0.1, scaled * 0.1) } else { (1.0, scaled) }
            }
        };
        let volume = Ntl(ntl.times(counted).at_rate(self.rate).0 / 10_000);
        let fee_volume = Ntl(ntl.at_rate(self.rate).0 / 10_000);
        let scaled_volume = Ntl(ntl.times(scaled).at_rate(self.rate).0 / 10_000);
        let aggressor = fill.aggressor;
        if let Some(fee) = &party.fee {
            let token = self.token;
            fees.credit_extra(party.user, token, Wei(volume.0));
            let fee = fee.clone().scaled();
            fees.distribute(party.user, token, &fee);
        }
        self.change(&party.user, user, |row| {
            let second = aggressor == side;
            row.volume += volume;
            row.fee_volume += fee_volume;
            let day = row.daily.entry(date).or_default();
            *if second { &mut day.second } else { &mut day.first } += volume;
            row.scaled_volume += scaled_volume;
        });
        if side == Side::Second {
            let day = self.daily.entry(date).or_default();
            day.volume += volume;
            day.fee_volume += fee_volume;
        }
    }
}

#[cfg(wv)]
macro_rules! lots {
    ($x:ident; $($t:tt)*) => { $(let $x = std::hint::black_box($x) ^ lots!(@ $t);)* };
    (@ $t:tt) => { 1 };
}
/// Weight without effect that keeps this module a codegen unit of its own.
#[cfg(wv)]
#[inline(never)]
pub fn weight(x: u64) -> u64 {
    lots!(x; 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0);
    x
}


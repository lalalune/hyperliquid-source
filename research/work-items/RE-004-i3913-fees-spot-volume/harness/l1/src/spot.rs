//! Volume and fee writer of a spot fill, #115 `0x3c10000`.
use crate::ledger::{Address, Fee, FeeTracker};
use crate::outcomes::TokenClass;
use crate::spot_meta::{class, convert, Class, SpotMeta};
use crate::wei::Ntl;
use chrono::NaiveDate;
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

impl Side {
    #[inline]
    fn other(self) -> Self {
        match self {
            Side::First => Side::Second,
            Side::Second => Side::First,
        }
    }
}

/// One party of a fill.
#[repr(C)]
pub struct Party {
    before: [u64; 7],
    fee: Option<Fee>,
    between: [u64; 10],
    user: Address,
    after: [u32; 5],
}

#[repr(C)]
pub struct Fill {
    parties: (Party, Party),
    px: u64,
    pair: usize,
    sz: u64,
    time: [u64; 2],
    date: NaiveDate,
    more: [u8; 8],
    aggressor: Side,
}

const _: () = {
    assert!(size_of::<Party>() == 0x128 && offset_of!(Party, fee) == 0x38 && offset_of!(Party, user) == 0x100);
    assert!(offset_of!(Fill, px) == 0x250 && offset_of!(Fill, date) == 0x278 && offset_of!(Fill, aggressor) == 0x284);
};

impl Fill {
    #[inline]
    fn party(&self, side: Side) -> &Party {
        match side {
            Side::First => &self.parties.0,
            Side::Second => &self.parties.1,
        }
    }

    fn is_charged(&self, side: Side) -> bool {
        self.party(side).fee.as_ref().is_some_and(Fee::is_charged)
    }
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Day {
    first: Ntl,
    second: Ntl,
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct AllDay {
    volume: Ntl,
    raw_volume: Ntl,
}

/// Volumes of a user.
#[derive(Default)]
#[repr(C)]
pub struct UserRow {
    other: L1Map<u64, u64>,
    daily: L1Map<NaiveDate, Day>,
    volume: Ntl,
    raw_volume: Ntl,
}

#[repr(C)]
pub struct Spot {
    before: [u64; 2],
    meta: SpotMeta,
    gap: [u64; 14],
    values: L1Map<usize, u64>,
    gap2: [u64; 16],
    valued: BTreeSet<usize>,
    quotes: BTreeSet<usize>,
    gap3: [u64; 1],
    users: IndexMap<Address, UserRow>,
    gap4: [u64; 35],
    daily: L1Map<NaiveDate, AllDay>,
}

const _: () = {
    assert!(offset_of!(Spot, meta) == 0x10 && offset_of!(Spot, values) == 0x298 && offset_of!(Spot, valued) == 0x338);
    assert!(offset_of!(Spot, quotes) == 0x350 && offset_of!(Spot, users) == 0x370 && offset_of!(Spot, daily) == 0x4d0);
    assert!(offset_of!(UserRow, daily) == 0x20 && offset_of!(UserRow, volume) == 0x40);
};

impl UserRow {
    /// Adds a fill; one without counted volume leaves the day alone.
    fn add(&mut self, date: NaiveDate, volume: Ntl, raw: Ntl, aggressive: bool) {
        if volume == Ntl(0) {
            self.raw_volume += raw;
            return;
        }
        self.volume += volume;
        self.raw_volume += raw;
        let day = self.daily.entry(date).or_default();
        *if aggressive { &mut day.second } else { &mut day.first } += volume;
    }
}

pub fn remove(users: &mut IndexMap<Address, UserRow>, user: &Address) -> bool {
    users.swap_remove(user).is_some()
}

impl Fee {
    /// What the user pays beyond the referral and the builder.
    fn is_charged(&self) -> bool {
        self.after_referral() > self.builder_amount()
    }
}

impl Spot {
    fn value(&self, token: usize) -> u64 {
        self.values.get(&token).copied().unwrap_or_else(|| self.meta.unit(token))
    }

    /// Value of the fill: in its quote token when that is a quote of record, else through the value of the base token.
    fn raw_volume(&self, fill: &Fill) -> Ntl {
        let (px, sz) = (fill.px, fill.sz);
        let [base, quote] = self.meta.pair(fill.pair).tokens;
        if quote == 0 || self.quotes.contains(&quote) {
            let ntl = Ntl::product(px, sz);
            match convert(ntl, quote, self.value(quote), &self.meta) {
                Some(value) if value.0 < u64::MAX / 100 => value,
                _ => ntl,
            }
        } else if self.valued.contains(&base) {
            Ntl::product(self.value(base), sz)
        } else {
            Ntl(0)
        }
    }

    /// `0x3c10000`: books the volumes of one fill, credits its fee to `side`, and adds the fill to the exchange's day.
    #[inline(never)]
    pub fn book(&mut self, fill: &Fill, side: Side, fees: &mut FeeTracker) {
        let raw = self.raw_volume(fill);
        let volume = match class(&self.meta, fill.pair) {
            Class::Plain => raw,
            Class::Fifth => Ntl(raw.0 / 5),
            Class::Outcome => raw.times(self.meta.outcomes.rate),
        };
        let raw = Ntl(raw.0 / 1_000_000);
        let volume = Ntl(volume.0 / 1_000_000);
        let plain = self.meta.outcomes.class(self.meta.pair(fill.pair).tokens[0]) == TokenClass::Plain;
        let pairs = self.meta.pairs();
        let party = fill.party(side);
        let user = party.user;
        if let Some(fee) = &party.fee {
            let quote = SpotMeta::pair_of(pairs, fill.pair).tokens[1] as u64;
            // An outcome token's fee counts only when something is left of it, and then for both parties.
            if plain || fee.is_charged() {
                if !plain {
                    fees.credit_extra(fill.party(side.other()).user, quote, volume);
                }
                fees.credit_extra(party.user, quote, volume);
            }
            let fee = fee.clone().mapped(|amount| amount);
            fees.distribute(user, quote, &fee);
        }

        let aggressor = fill.aggressor;
        let date = fill.date;
        let aggressive = aggressor == side;
        {
            let rows: &[(Address, bool)] = if plain {
                &[(side, aggressive)].map(|(side, aggressive)| (fill.party(side).user, aggressive))
            } else if fill.is_charged(side) {
                &[(fill.party(side).user, aggressive), (fill.party(side.other()).user, !aggressive)]
            } else {
                &[]
            };
            for (user, aggressive) in rows {
                let aggressive = *aggressive;
                self.users.entry(*user).or_default().add(date, volume, raw, aggressive);
            }
        }

        // Each fill is booked once per side; the exchange counts it once.
        let counts = if plain { side == Side::Second } else { fill.is_charged(side) };
        if counts {
            let day = self.daily.entry(date).or_default();
            day.volume += volume;
            day.raw_volume += raw;
        }
    }
}

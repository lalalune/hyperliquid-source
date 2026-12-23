//! The exchange fields that the per-user fee selection reads, at their #115 offsets.
use crate::fees::{Bps, FeeTracker, FeeUpdate, RateMap, Trial, TrialEnd, UserFees, window};
use crate::perp::PerpDex;
use crate::qtys::Wei;
use crate::qtys::impl_ntl::Ntl;
use crate::scaled_vlm::Vlm;
use crate::spot::SpotHouse;
use base::{L1Map, StakeUse, StakeUseIter, User};
use chrono::NaiveDate;
use indexmap::{IndexMap, IndexSet};

#[repr(C)]
pub struct SubAccount {
    pub name: String,
    pub user: User,
    pub master: User,
}

pub enum StakeLink {
    Pending,
    Trading(User),
    Staking,
}

#[repr(C)]
pub struct SubAccounts {
    pub map: IndexMap<User, Vec<SubAccount>>,
}
impl SubAccounts {
    #[inline]
    pub fn of(&self, user: User) -> Option<&Vec<SubAccount>> {
        self.map.get(&user)
    }
}

#[repr(C)]
pub struct UserSet {
    pub set: IndexSet<User>,
}
impl UserSet {
    pub fn contains(&self, user: User) -> bool {
        self.set.contains(&user)
    }
}

#[repr(C)]
pub struct StakeLinks {
    pub map: L1Map<User, StakeLink>,
}
impl StakeLinks {
    pub fn is_staking(&self, user: User) -> bool {
        matches!(self.map.get(&user), Some(StakeLink::Staking))
    }
    pub fn trading(&self, user: User) -> Option<User> {
        match self.map.get(&user) {
            Some(StakeLink::Trading(x)) => Some(*x),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Free {
    pub free: Wei,
    pub rest: [u64; 2],
}

#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum Chain {
    A,
    B,
    Mainnet,
}

base::error_type!();

#[repr(C)]
pub struct Staking {
    pub x: [u64; 39],
}
impl Staking {
    /// Stands for 0x4221a90, which has its own packet.
    #[inline(never)]
    pub fn delegated_wei(&self, user: User) -> Wei {
        Wei(self.x[std::hint::black_box(&user).0[0] as usize % 39])
    }
}

#[repr(C)]
pub struct Exchange<P> {
    /// Not `Freeze`: #115 reads every field again after each call.
    pub cell: std::cell::Cell<u64>,
    pub a: [u64; 11],
    pub today: NaiveDate,
    pub b: [u32; 227],
    pub spot: SpotHouse,
    pub c: [u64; 113],
    pub pad: P,
    pub perps: Vec<PerpDex>,
    pub fees: FeeTracker,
    pub d: [u8; 0x2f2],
    pub chain: Chain,
    pub e: [u8; 0x2dd],
    pub staking: Staking,
    pub free: L1Map<User, Free>,
    pub f: [u64; 0x591],
    pub sub_accounts: SubAccounts,
    pub excluded: UserSet,
    pub g: [u64; 0x77],
    pub links: StakeLinks,
}

impl<P> Exchange<P> {
    #[inline]
    fn daily_vlm(&self, user: User, today: NaiveDate) -> Vlm {
        let mut vlm = window(&self.spot.user(user).vlms, today, 14);
        if self.fees.double_spot {
            vlm.accrue(vlm);
        }
        for dex in &self.perps {
            if self.chain != Chain::Mainnet
                || matches!(
                    dex.collateral,
                    0 | 18 | 44 | 53 | 55 | 58 | 59 | 60 | 108 | 109
                )
            {
                vlm.accrue(window(&dex.user(user).vlms, today, 14));
            }
        }
        vlm
    }

    #[inline]
    fn total_vlm(&self, subs: &SubAccounts, date: NaiveDate, user: User) -> Vlm {
        let users =
            std::iter::once(user).chain(subs.of(user).into_iter().flatten().map(|s| s.user));
        let mut vlm = Vlm::default();
        for x in users {
            vlm.accrue(self.daily_vlm(x, date));
        }
        vlm
    }

    #[inline]
    fn subs(&self, user: User) -> Option<&Vec<SubAccount>> {
        self.sub_accounts.of(user)
    }

    #[inline(never)]
    fn requirement(a: &u8, this: &Self, user: User, b: &u8, kind: StakeUse) -> Result<Wei, Error> {
        std::hint::black_box((this as *const Self, kind as u8, user, a, b));
        Ok(Wei(1))
    }

    #[inline]
    fn owner_bps(&self, user: User, supply: Option<Wei>) -> Bps {
        let Some(supply) = supply else {
            return Bps(0.0);
        };
        let supply = if self.chain == Chain::Mainnet {
            Wei(100_000_000_000_000_000)
        } else {
            supply
        };
        let delegated = self.staking.delegated_wei(user);
        if delegated.0 == 0 {
            return Bps(0.0);
        }
        self.locked(user).map_or_else(
            |_| Bps(0.0),
            |locked: Wei| {
                let Some(staked) = delegated.0.checked_sub(locked.0) else {
                    return Bps(0.0);
                };
                if supply.0 == 0 {
                    return Bps(0.0);
                }
                Bps(staked as f64 / supply.0 as f64 * 10_000.0)
            },
        )
    }
    #[inline]
    fn free_wei(&self, user: User) -> Wei {
        self.free.get(&user).map_or(Wei(0), |x| x.free)
    }

    #[inline]
    fn locked(&self, user: User) -> Result<Wei, Error> {
        let free = self.free_wei(user);
        let (a, b) = (4u8, 1u8);
        let uses = StakeUseIter::default()
            .map(|kind| Self::requirement(&a, self, user, &b, kind))
            .collect::<Result<Vec<Wei>, _>>()?;
        let used: Wei = uses.into_iter().sum();
        Ok(Wei(used.0.saturating_sub(free.0)))
    }

    #[inline]
    fn staked_bps(&self, user: User, supply: Option<Wei>) -> Bps {
        if self.links.is_staking(user) {
            return Bps(0.0);
        }
        let linked = self.links.trading(user);
        self.owner_bps(*linked.as_ref().unwrap_or(&user), supply)
    }

    #[inline(never)]
    pub fn fee_updates(
        &self,
        user: &User,
        today: NaiveDate,
        exchange_add: Ntl,
        supply: Option<Wei>,
    ) -> Vec<FeeUpdate> {
        let mut res = vec![];
        if self.is_excluded(*user) {
            return res;
        }
        let old = self.fees.user_fees(*user);
        let vlm = self.total_vlm(&self.sub_accounts, self.today, *user);
        let mut rates = self.fees.rates;
        let scale = self.fees.select(&mut rates, vlm, exchange_add);
        let staked = self.staked_bps(*user, supply);
        let mut fees = UserFees {
            rates,
            staked,
            trial: None,
            scale,
        };
        fees.rates = self.fees.discounted(&fees.rates, staked);
        let mut ended = None;
        let mut on = None;
        let mut trial = None;
        if let Some(t) = &old.trial {
            let with = self.fees.discounted(&t.rates, staked);
            let saved = fees.rates.zip(&with, |a, b| (a - b).max(0.0));
            let next = Trial {
                rates: t.rates,
                without: fees.rates,
                end: t.end,
            };
            let useful = Some(next).filter(|_| saved.any());
            let new = fees.rates.zip(&with, |a, b| b.min(a));
            match useful {
                None => {
                    ended = Some(TrialEnd::NotUseful);
                    on = Some(today);
                }
                Some(_) if today > t.end || (cfg!(feature = "last_day_ends") && today == t.end) => {
                    ended = Some(TrialEnd::Expired);
                    on = Some(today);
                }
                Some(_) => {
                    trial = useful;
                    fees.rates = new;
                }
            }
        }
        fees.trial = trial;
        if let Some(subs) = self.subs(*user) {
            for sub in subs {
                if fees != self.fees.user_fees(sub.user) {
                    res.push(FeeUpdate {
                        ended,
                        on,
                        fees,
                        user: sub.user,
                    });
                }
            }
        }
        if fees != old {
            res.push(FeeUpdate {
                ended,
                on,
                fees,
                user: *user,
            });
        }
        res
    }

    fn is_excluded(&self, user: User) -> bool {
        self.excluded.contains(user)
    }
}

/// Makes the growth path of the update list part of this crate.
pub fn keep(list: &mut Vec<FeeUpdate>, x: FeeUpdate) {
    list.push(x);
}

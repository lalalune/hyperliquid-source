// SPDX-License-Identifier: MIT
//! Node #115, 0x3c1ae50: distribution of one scaled fill fee over the user ledger.
//! Offsets and order of effects are observed. Names are inferred.
#![forbid(unsafe_code)]
use base::Address;
use base::l1_map::{Entry, L1Map};
use indexmap::IndexMap;
use l1::qtys::Wei;

/// The six words of one user and token.
#[derive(Default, Debug)]
#[repr(C)]
pub struct TokenCredits {
    pub volume: Wei,
    pub credited: Wei,
    pub claimed: Wei,
    pub referred: Wei,
    pub net: Wei,
    pub trial: Wei,
}

/// Only `tokens` is used here. The other fields fix its place and the row size.
#[derive(Default)]
#[repr(C)]
pub struct UserFees {
    before: [u64; 4],
    rows: Vec<u64>,
    between: [u64; 13],
    pub tokens: L1Map<u64, TokenCredits>,
    after: [u64; 4],
}

#[derive(Default)]
#[repr(C)]
pub struct FeeTracker {
    schedule: [u64; 22],
    pub users: IndexMap<Address, UserFees>,
    between: [u64; 8],
    pub unclaimed: L1Map<Address, L1Map<u64, Wei>>,
}

/// One recipient of a builder fee, in 1/100000 of its total.
#[repr(C)]
pub struct Share {
    pub parts: u64,
    pub user: Address,
}

#[repr(C)]
pub struct Builder {
    pub shares: Vec<Share>,
    pub total: Wei,
    pub user: Address,
}

#[repr(C)]
pub struct FillFee {
    pub referral: Option<(Wei, Address)>,
    pub builder: Option<Builder>,
    pub gross: Wei,
    pub rebate: Wei,
    pub trial: Wei,
}

#[inline(never)]
fn or_default(entry: indexmap::map::Entry<'_, Address, UserFees>) -> &mut UserFees {
    entry.or_default()
}

/// 0x4718060 is a second copy of 0x4717c50 with an address in its second argument, which it
/// overwrites unread. `black_box` keeps that argument.
#[inline(never)]
fn recipient_row<'a>(
    entry: indexmap::map::Entry<'a, Address, UserFees>,
    user: &Address,
) -> &'a mut UserFees {
    entry.or_insert_with(|| {
        std::hint::black_box(user);
        UserFees::default()
    })
}

#[inline(never)]
fn entry<K: Ord, V>(map: &mut L1Map<K, V>, key: K) -> Entry<'_, K, V> {
    map.entry(key)
}

#[inline(never)]
fn value<K: Ord, V: Default>(entry: Entry<'_, K, V>) -> &mut V {
    entry.or_default()
}

impl FeeTracker {
    /// 0x3c1a250. A zero amount creates no row.
    #[inline(never)]
    fn credit(&mut self, user: &Address, token: u64, amount: Wei) {
        if amount == Wei(0) {
            return;
        }
        let row = or_default(self.users.entry(*user));
        value(entry(&mut row.tokens, token)).credited += amount;
        let tokens = value(entry(&mut self.unclaimed, *user));
        *value(entry(tokens, token)) += amount;
    }

    #[inline]
    fn credit_share(&mut self, user: Address, token: u64, amount: Wei) {
        self.credit(&user, token, amount);
    }

    pub fn distribute(&mut self, user: &Address, token: u64, fee: &FillFee) {
        let row = or_default(self.users.entry(*user));
        let cell = value(entry(&mut row.tokens, token));
        cell.trial += fee.trial;
        if let Some((amount, recipient)) = &fee.referral {
            let amount = *amount;
            let mut net = fee.gross;
            net -= fee.rebate;
            net -= fee.trial;
            cell.net += net;
            cell.referred += amount;
            let row = recipient_row(self.users.entry(*recipient), recipient);
            value(entry(&mut row.tokens, token)).credited += amount;
        }
        if let Some(Builder {
            shares,
            total,
            user,
        }) = &fee.builder
        {
            let total = *total;
            if total > Wei(0) {
                let mut left = total;
                for share in shares {
                    // Every share is a part of the original total.
                    let (recipient, amount) =
                        (share.user, total.scale(share.parts as f64 / 100_000.));
                    let Some(amount) = amount else { continue };
                    let Some(rest) = left.checked_sub(amount) else {
                        continue;
                    };
                    self.credit_share(recipient, token, amount);
                    left = rest;
                }
                self.credit(user, token, left);
            }
        }
    }

    /// Other users of the map code, which keep its lookup and hash out of line.
    pub fn row(&self, user: &Address) -> Option<&UserFees> {
        self.users.get(user)
    }

    pub fn row_mut(&mut self, user: &Address) -> Option<&mut UserFees> {
        self.users.get_mut(user)
    }

    pub fn forget(&mut self, user: &Address) -> bool {
        self.users.swap_remove(user).is_some()
    }
}

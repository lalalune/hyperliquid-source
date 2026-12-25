//! The collectors: `filter_map` over a ring-or-tree map, collected into a vector.
use crate::model::*;
use chrono::{DateTime, Utc};
use sampler::{Address, Pricing};

/// 0x70-byte error enum; 0x156 is the unknown dex index, built by `ok_or` and dropped on success.
#[repr(u16)]
#[derive(Debug)]
#[allow(dead_code)]
pub enum Error {
    Pad([u64; 13]) = 0,
    Small(u16, u32) = 1,
    One(String) = 2,
    Two(String, String) = 3,
    Boxed(Box<dyn core::any::Any>) = 0x3d,
    Many(Vec<String>) = 0x40,
    Text(String) = 0x100,
    UnknownDex = 0x156,
    Last = 0x1a1,
}
pub mod clearinghouses {
    pub struct Clearinghouses(pub Vec<[u64; 162]>);
    impl Clearinghouses {
        pub fn get(&self, dex: usize) -> &[u64; 162] {
            self.0.get(dex).ok_or(super::Error::UnknownDex).unwrap()
        }
    }
}

impl Chain {
    /// leadingVaults: open vaults led by the user.
    #[inline(always)]
    pub fn vaults_led_by(&self, user: &Address) -> Vec<VaultRow> {
        self.vaults
            .iter()
            .filter_map(|(address, vault)| {
                if vault.leader == *user && !vault.closed { Some(VaultRow { address: *address, name: vault.name.clone() }) } else { None }
            })
            .collect()
    }

    /// userVaultEquities: vaults in which the user has a share.
    #[inline(always)]
    pub fn equities_of(&self, user: &Address) -> Vec<EquityRow> {
        self.vaults
            .iter()
            .filter_map(|(address, vault)| {
                let equity = vault.equity(
                    *user,
                    Pricing { clearinghouse: self.clearinghouses.get(0), option: &self.option, prices: &self.prices },
                );
                if equity == 0 {
                    return None;
                }
                let equity = equity as i64 as f64 / 1_000_000.0;
                let time = DateTime::<Utc>::from_naive_utc_and_offset(vault.time(*user), Utc);
                Some(EquityRow { vault: *address, equity, time: time.timestamp_millis().max(0) as u64 })
            })
            .collect()
    }

    /// votes: the user's vote on every proposal that has one.
    #[inline(always)]
    pub fn votes_of(&self, user: &Address) -> Vec<VoteRow> {
        self.proposals
            .iter()
            .filter_map(|(id, proposal)| proposal.votes.get(user).map(|vote| (*id, *vote)))
            .collect()
    }
}

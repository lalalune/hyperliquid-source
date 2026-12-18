// SPDX-License-Identifier: MIT
//! Normal-return state effects of node #115 ELF VA 0x3c36ba0..0x3c374dd.
//! This owned view preserves the two follow-up storage representations and
//! their transition thresholds. It does not expose the native pointer ABI.
//! Logging, allocation failure and unwind are outside this view's contract.
extern crate alloc;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};

pub type Address = [u8; 20];

/// History rows preserve uninterpreted payloads; only their keys are read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum History {
    Compact(VecDeque<(u64, [u8; 72])>),
    Tree(BTreeMap<u64, [u8; 72]>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retirement {
    pub history_key: u64,
    pub owner: Address,
}

/// Compact entries must be sorted by their twenty-byte keys. Unique keys and
/// valid owned containers are premises, as for the native collection writers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Followups {
    Compact(VecDeque<(Address, Retirement)>),
    Tree(BTreeMap<Address, Retirement>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// Native state +0x48.
    pub history: History,
    /// Native state +0x180. Membership alone never suppresses the update.
    pub retired: BTreeSet<Address>,
    /// Native state +0x1e8.
    pub followups: Followups,
}

impl State {
    /// Record a retired signer and its owner, including representation changes.
    /// The history's last logical key, or zero, is captured before the writes.
    /// Unrelated history payloads and follow-up entries are preserved.
    #[inline(never)]
    pub fn record_retirement(&mut self, owner: &Address, signer: &Address) {
        let history_key = match &self.history {
            History::Compact(rows) => rows.back().map_or(0, |row| row.0),
            History::Tree(rows) => rows.last_key_value().map_or(0, |(key, _)| *key),
        };
        self.retired.insert(*signer);
        let value = Retirement {
            history_key,
            owner: *owner,
        };

        // This precedes lookup, so even replacement can demote a small tree.
        if let Followups::Tree(rows) = &mut self.followups {
            if rows.len() < 32 {
                let rows = core::mem::take(rows).into_iter().collect();
                self.followups = Followups::Compact(rows);
            }
        }
        if let Followups::Compact(rows) = &mut self.followups {
            match rows.binary_search_by(|(key, _)| key.cmp(signer)) {
                Ok(index) => {
                    rows[index].1 = value;
                    return;
                }
                Err(index) if rows.len() < 64 => {
                    rows.insert(index, (*signer, value));
                    return;
                }
                Err(_) => {
                    let rows = core::mem::take(rows).into_iter().collect();
                    self.followups = Followups::Tree(rows);
                }
            }
        }
        if let Followups::Tree(rows) = &mut self.followups {
            rows.insert(*signer, value);
        }
    }
}

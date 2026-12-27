// SPDX-License-Identifier: MIT
//! Expire consensus rounds and update the latency rows consumed by the
//! projection at 0x5a327a0. The owner at 0x5a722f0 supplies one time sample.

use crate::guards::TimedEma;
use crate::l1_map::{L1Map, SMALL_CAPACITY_THRESHOLD};
use crate::latency_ema_projection::{Key, Record};
use crate::time::{NaiveDateTime, Sample, absolute_seconds};
use std::collections::BTreeSet;

const LIMIT: f64 = 0.2;

/// Fields used by the two retention paths, keyed by round number.
pub struct Round {
    pub at: NaiveDateTime,
    pub votes: L1Map<Key, NaiveDateTime>,
}

/// One validator. The latest round and the last timely vote advance independently.
pub struct Stats {
    pub latest: Option<f64>,
    pub ema: TimedEma,
    pub round: u64,
    pub last: NaiveDateTime,
}

impl Stats {
    /// The reader consumes the accumulator pair, even when the most recent
    /// latency was too large to count as a timely vote.
    pub fn record(&self) -> Record {
        let (num, denom) = self.ema.tracker().accumulators();
        Record { num, denom }
    }
}

/// The arguments of the per-validator log write at 0x4e3b880.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VoteLine {
    pub key: Key,
    pub number: u64,
    pub latency: f64,
    pub at: NaiveDateTime,
}

/// 0x4de2150 reaches 0x57d4af0 for a ring or 0x514ef40 for a tree.
/// Both walk rounds and votes in key order. The caller owns the clock and log.
pub fn retain(
    rounds: &mut L1Map<u64, Round>,
    now: NaiveDateTime,
    members: &BTreeSet<Key>,
    start: NaiveDateTime,
    all: &mut L1Map<Key, Stats>,
    mut write: impl FnMut(VoteLine),
) {
    let mut keep = |number: u64, round: &Round| {
        if (Sample(round.at) + LIMIT).0 > now {
            return true;
        }

        let mut missing = members.clone();
        for (&key, &at) in &round.votes {
            let Some(stats) = all.get_mut(&key) else {
                continue;
            };
            let latency = if at > round.at {
                absolute_seconds(&at, &round.at)
            } else {
                0.
            };
            write(VoteLine {
                key,
                number,
                latency,
                at: round.at,
            });
            if latency < LIMIT {
                stats.last = stats.last.max(at);
                stats.ema.observe(latency, round.at, start);
                missing.remove(&key);
            }
            if number > stats.round {
                stats.round = number;
                stats.latest = Some(latency);
            }
        }

        if now > start {
            for key in missing {
                if let Some(stats) = all.get_mut(&key) {
                    stats.ema.observe(2. * LIMIT, round.at, start);
                }
            }
        }
        false
    };

    match rounds {
        L1Map::Small(rows) => rows.retain(|(number, round)| keep(*number, round)),
        L1Map::Large(tree) => {
            tree.retain(|number, round| keep(*number, round));
            if tree.len() < SMALL_CAPACITY_THRESHOLD / 2 {
                *rounds = L1Map::Small(std::mem::take(tree).into_iter().collect());
            }
        }
    }
}

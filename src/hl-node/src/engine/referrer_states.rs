//! The file of a `referrerStates` snapshot: every registered owner of a referral
//! code, with the users that joined by it, as node #115 writes them.
//!
//! `/info` `fileSnapshot` (`0x273bd20`) and `compute-referrer-states` (`0x273bb10`)
//! make the same file. Evidence:
//! `research/work-items/RE-012-i11361-referrer-states-file`.

use std::collections::BTreeSet;

use info_api::save_l4_snapshots::{FileFormat, file_format};
use serde::Serialize;

use super::NodeEngine;
use crate::l4_snapshot::{decimal, encode, hex, publish, write};

/// The fee cell of one token (`0x2f0fee0`, written by `0x273b200`).
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Totals {
    cum_vlm: String,
    cum_rewarded_fees_since_referred: String,
    cum_fees_rewarded_to_referrer: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Referral {
    /// The totals of token 0.
    #[serde(flatten)]
    totals: Totals,
    time_joined: u64,
    user: String,
    token_to_state: Vec<(u64, Totals)>,
}

/// `ready` is the only stage of an owner. The function `0x2f10640` has two more,
/// for users without a code, whom the walk leaves out (`0x24e5a2f`).
#[derive(Serialize)]
#[serde(tag = "stage", content = "data", rename_all = "camelCase")]
enum Stage {
    #[serde(rename_all = "camelCase")]
    Ready { code: String, n_referrals: usize, referral_states: Vec<Referral> },
}

/// Milliseconds since 1970 of a stored date word, seconds and nanoseconds, and 0
/// before (`0x2f104c7`). The word is `year << 13 | ordinal << 4 | flags`.
fn joined([date, seconds, nanos]: [u32; 3]) -> u64 {
    let year = i64::from(date as i32 >> 13);
    let ordinal = i64::from(date >> 4 & 0x1ff);
    let before = year - 1;
    let leaps = before.div_euclid(4) - before.div_euclid(100) + before.div_euclid(400);
    let days = before * 365 + leaps + ordinal - 719_163;
    let ms = (days * 86_400 + i64::from(seconds)) * 1000 + i64::from(nanos / 1_000_000);
    ms.max(0) as u64
}

impl NodeEngine {
    /// The fee cell of `user` in `token`, and its second amount, which orders the rows.
    fn referral_totals(&self, user: [u8; 20], token: u64) -> Result<(Totals, f64), String> {
        let decimals = usize::try_from(token)
            .ok()
            .and_then(|index| self.ledgers.spot.tokens.get(index))
            .ok_or_else(|| format!("no token {token}"))?
            .wei_decimals;
        let unit: f64 = format!("1e{decimals}").parse().expect("a power of ten");
        let volumes = self.ledgers.referrals.volume_rows.get(&user);
        let volume = volumes.and_then(|row| row.get(&token)).copied().unwrap_or(0);
        let cell = self.ledgers.referral_links.fees.get(&(user, token)).copied().unwrap_or_default();
        let rewarded = cell.net_fee as f64 / unit;
        let totals = Totals {
            cum_vlm: decimal(volume as f64 / 100.0),
            cum_rewarded_fees_since_referred: decimal(rewarded),
            cum_fees_rewarded_to_referrer: decimal(cell.primary_paid as f64 / unit),
        };
        Ok((totals, rewarded))
    }

    /// Owners by address (`0x2daff70`). A linked user without a fee row is left out
    /// (`0x2ee5f16`), and the others are sorted by the fees since they joined, largest
    /// first (`0x2eda1b0`). A token that is not listed panics in #115 (`0x2f105e5`).
    fn referrer_states(&self) -> Result<Vec<(String, Stage)>, String> {
        let (state, links) = (&self.ledgers.referrals, &self.ledgers.referral_links);
        let owner = |(owner, record): (&[u8; 20], &action_dispatch::referral_code::Referrer)| {
            let mut rows = Vec::new();
            for (&user, &time) in &record.history {
                let volumes = state.volume_rows.get(&user);
                let mut tokens: BTreeSet<u64> = volumes.into_iter().flat_map(|row| row.keys().copied()).collect();
                tokens.extend(links.fees.range((user, 0)..=(user, u64::MAX)).map(|(key, _)| key.1));
                if tokens.is_empty() && volumes.is_none() && !links.users.contains_key(&user) {
                    continue;
                }
                let (totals, rewarded) = self.referral_totals(user, 0)?;
                let token_to_state = tokens
                    .into_iter()
                    .map(|token| Ok((token, self.referral_totals(user, token)?.0)))
                    .collect::<Result<_, String>>()?;
                rows.push((rewarded, Referral { totals, time_joined: joined(time), user: hex(&user), token_to_state }));
            }
            rows.sort_by(|(a, _), (b, _)| b.total_cmp(a));
            let referral_states: Vec<_> = rows.into_iter().map(|(_, row)| row).collect();
            let n_referrals = referral_states.len();
            Ok((hex(owner), Stage::Ready { code: record.code.clone(), n_referrals, referral_states }))
        };
        state.referrers.iter().map(owner).collect()
    }

    fn referrer_states_file(&self, include_height: bool, path: &str) -> Result<Option<Vec<u8>>, String> {
        let rows = self.referrer_states()?;
        let height = include_height.then(|| self.latest_height());
        match file_format(path) {
            FileFormat::Discard => Ok(None),
            format => encode(&rows, height, format == FileFormat::Rmp).map(Some),
        }
    }

    /// `/info`. An error is state that this engine cannot show. A file that cannot
    /// be written is only printed, as #115 drops that failure (`0x273be8c`).
    pub(crate) fn save_referrer_states_http(&self, include_height: bool, path: &str) -> Result<(), String> {
        if let Some(bytes) = self.referrer_states_file(include_height, path)? {
            publish(self, &bytes, path);
        }
        Ok(())
    }

    /// `compute-referrer-states`, which asks for no height (`0x2ae5c79`).
    pub fn save_referrer_states(&self, path: &str) -> Result<(), String> {
        self.referrer_states_file(false, path)?.map_or(Ok(()), |bytes| write(path, &bytes))
    }
}

#[cfg(test)]
mod tests;

//! The `userRateLimit` reply (request 21). The closure `0x2a3bf20` copies the
//! rate budget `0x2b91990` of the request user: the total volume, the charged
//! weight (usage row +0x08) and the reserved weight (row +0x28). See
//! RE-012-i11361-user-rate-limit-fields and RE-012-i11361-action-usage-charge.

use info_api::response::extended::UserRateLimitSnapshot;

/// Requests that every user may send before any volume (`0x2b91ce7`).
const BASE_REQUESTS: u64 = 10_000;

/// `total` is the scaled volume in units of 0.01 USD. `0x2a3bf20` converts it
/// to binary64 and divides by 100.0 (`0x459498`); `0x2b91990` adds `total / 100`
/// to the base and takes both saturating differences of the two row words.
pub(crate) fn json(total: u64, charged: u64, reserved: u64) -> String {
    reply(
        total as f64 / 100.0,
        charged.saturating_sub(reserved),
        BASE_REQUESTS + total / 100,
        reserved.saturating_sub(charged),
    )
}

/// The arm-22 writer: `cumVlm` goes through the float writer `0x2edf980`.
fn reply(cum_vlm: f64, used: u64, cap: u64, surplus: u64) -> String {
    UserRateLimitSnapshot {
        cum_vlm: crate::spot_state::decimal(cum_vlm),
        n_requests_used: used,
        n_requests_cap: cap,
        n_requests_surplus: surplus,
    }
    .to_json()
}

/// The immutable inputs to 0x2b91990 on a named start. The live charge
/// is read from the engine on each request. None of the actions currently
/// admitted on a state-file start changes the volumes or buys weight.
pub(crate) struct NamedBudgets {
    // User to total in cents and reserved request weight. Missing means zero.
    rows: std::collections::BTreeMap<[u8; 20], (u64, u64)>,
}

impl NamedBudgets {
    fn load(state: node115_abci::state::named_checkpoint_typed::NamedCheckpoint) -> Self {
        let mut rows = std::collections::BTreeMap::<[u8; 20], (u64, u64)>::new();
        // 0x2a8b0a0 takes the scaled lane of each venue. 0x2b91a56
        // adds a further word from each perpetual row, distinct from
        // both S.r (raw volume) and the reserve in ust.r.
        let locus = state.locus;
        for house in locus.cls.0 {
            for (user, row) in house.user_states.user_to_state.0 {
                let value = row.volume.scaled.saturating_add(row.r);
                if value != 0 {
                    let total = &mut rows.entry(user.0).or_default().0;
                    *total = total.saturating_add(value);
                }
            }
        }
        for (user, row) in locus.scl.user_states.0 {
            if row.volume.scaled != 0 {
                let total = &mut rows.entry(user.0).or_default().0;
                *total = total.saturating_add(row.volume.scaled);
            }
        }
        for (user, row) in locus.ust.rows {
            if row.r != 0 {
                rows.entry(user.0).or_default().1 = row.r;
            }
        }
        Self { rows }
    }
}

/// RE-010-i11358-reserve-weight. A missing or changed source must not
/// silently turn a restored account into a new one. Only cache success.
pub(crate) fn named(engine: &crate::engine::NodeEngine, user: &[u8; 20]) -> Result<String, &'static str> {
    use node115_abci::abci_hash::blake3_hash;
    use node115_abci::state::named_checkpoint_typed::decode_named_checkpoint;

    let cache = &engine.named_budgets;
    let records = if let Some(records) = cache.get() {
        records
    } else {
        let start = engine.started().ok_or("missing rate budget source")?;
        let path = engine.data_dir().join(crate::state_start::START_FILE);
        let bytes = std::fs::read(path).map_err(|_| "rate budget source unavailable")?;
        if blake3_hash(&bytes) != start.digest {
            return Err("rate budget source changed");
        }
        let state = decode_named_checkpoint(&bytes).map_err(|_| "invalid rate budget source")?;
        cache.get_or_init(|| NamedBudgets::load(state))
    };
    let (total, reserved) = records.rows.get(user).copied().unwrap_or_default();
    Ok(json(total, engine.charged_weight(user), reserved))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every arm-22 reply of the interpreted #115 writer (RE-015-i3921-info-reply-bytes-115).
    #[test]
    fn the_writer_matches_node_115() {
        let replies = include_str!(
            "../../../research/work-items/RE-015-i3921-info-reply-bytes-115/replies.tsv"
        );
        let mut count = 0;
        for line in replies.lines().filter(|line| line.starts_with("userRateLimit\t")) {
            let fields: Vec<_> = line.split('\t').collect();
            let words: Vec<_> = fields[1].trim_matches(['[', ']']).split(',').collect();
            let cum_vlm = f64::from_bits(u64::from_str_radix(&words[0][1..], 16).unwrap());
            let [used, cap, surplus] = [1, 2, 3].map(|i| words[i].parse::<u64>().unwrap());
            assert_eq!(reply(cum_vlm, used, cap, surplus), fields[6], "{line}");
            count += 1;
        }
        assert_eq!(count, 3);
    }

    /// The arithmetic of `0x2b91990` and `0x2a3bf20`.
    #[test]
    fn the_budget_follows_the_volume_and_both_row_words() {
        let at = |total, charged, reserved| json(total, charged, reserved);
        assert_eq!(at(0, 0, 0), r#"{"cumVlm":"0.0","nRequestsUsed":0,"nRequestsCap":10000,"nRequestsSurplus":0}"#);
        // 250,000.50 USD: one more request per whole USD.
        assert_eq!(
            at(25_000_050, 142, 100),
            r#"{"cumVlm":"250000.5","nRequestsUsed":42,"nRequestsCap":260000,"nRequestsSurplus":0}"#
        );
        assert_eq!(
            at(99, 7, 107),
            r#"{"cumVlm":"0.99","nRequestsUsed":0,"nRequestsCap":10000,"nRequestsSurplus":100}"#
        );
        // The f64 rounds; the cap divides the integer.
        let max = at(u64::MAX, u64::MAX, 0);
        assert!(max.ends_with(r#","nRequestsUsed":18446744073709551615,"nRequestsCap":184467440737105516,"nRequestsSurplus":0}"#), "{max}");
    }
}

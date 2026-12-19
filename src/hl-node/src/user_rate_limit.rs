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

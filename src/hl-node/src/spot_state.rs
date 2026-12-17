//! The reply to `spotClearinghouseState`, as node #115 makes it.
//!
//! Evidence: `research/work-items/RE-012-i3929-spot-state-reply`. The engine has
//! no outcome tokens, portfolio margin or EVM escrows, so their members are never
//! written.

use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
use info_api::response::spot::{Balance, SpotState, write_spot_state};

/// `entryNtl` has eight decimals for every token (`0x458cd0`).
const NTL_UNIT: f64 = 1e8;

/// Ten decimals at most, and at least one (`0x2edf980`). Zero has no sign.
pub(crate) fn decimal(value: f64) -> String {
    let text = format!("{value:.10}");
    let text = text.trim_end_matches('0');
    let text = if text == "-0." { "0." } else { text };
    if text.ends_with('.') { format!("{text}0") } else { text.to_owned() }
}

/// `balances` has the balance of one user in each token, in the order of the token
/// index. The rows keep it (`0x26cf181`).
pub fn json(
    tokens: &[SpotTokenSpec],
    balances: impl IntoIterator<Item = (usize, SpotBalance)>,
) -> Result<String, String> {
    let mut rows = Vec::new();
    for (index, balance) in balances {
        // #115 does not look at the entry value here (`0x294cde0`).
        if balance.total == 0 && balance.hold == 0 {
            continue;
        }
        let token = tokens.get(index).ok_or_else(|| format!("no token {index}"))?;
        let unit: f64 = format!("1e{}", token.wei_decimals).parse().expect("a power of ten");
        rows.push((
            index as u64,
            // The stored name of the first token is not used (`0x3c4970b`).
            if index == 0 { "USDC" } else { token.name.as_str() },
            decimal(balance.total as f64 / unit),
            decimal(balance.hold as f64 / unit),
            decimal(balance.entry_ntl as f64 / NTL_UNIT),
        ));
    }
    let balances: Vec<_> = rows
        .iter()
        .map(|(token, coin, total, hold, entry_ntl)| Balance {
            coin,
            token: Some(*token),
            total,
            hold,
            entry_ntl,
            ..Balance::default()
        })
        .collect();
    let mut out = Vec::new();
    write_spot_state(&mut out, &SpotState { balances: &balances, ..SpotState::default() })
        .expect("writing to memory");
    Ok(String::from_utf8(out).expect("the writer emits UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::decimal;

    #[test]
    fn a_value_that_rounds_to_zero_has_no_sign() {
        assert_eq!([-1e-11, -1e-10, -20.0, 0.0].map(decimal), ["0.0", "-0.0000000001", "-20.0", "0.0"]);
    }
}

//! `quote_token_to_status`: which spot tokens are quote tokens, and so may pay the fee for a
//! new account in a `spotSend` (`0x2bfc4e0`, status 0). Evidence:
//! `research/work-items/RE-004-i3908-quote-token-status`.
//!
//! #115 writes it in two places. `0x3c497c0` (SpotMeta, slot `0x64e7cc8`) enables a token, from
//! spotDeploy's `enableQuoteToken` arm (`0x2c52d30`, no override) and from `0x28cf50e` (with
//! the override). `0x2c53550` is spotDeploy's `disableQuoteToken` arm. Both keep a second map at
//! SpotMeta `+0x2c8` from the token to the 12 bytes the caller copies from exchange `+0x60`
//! (inferred to be the block time); the first value is kept.

use std::collections::BTreeMap;

/// `0x3c49877` and `0x2c53601`: the token cannot be a quote token.
pub const TAG_NOT_ELIGIBLE: u16 = 0x101;
/// The tag of a refusal with a text (`0x3c4985d`, `0x3c49972`, `0x2c537c9`).
pub const TAG_TEXT: u16 = 0xee;
/// `0x7bc21f`
pub const FEE_SHARE_NOT_ZERO: &str = "quote token deployer trading fee is not zero";
/// `0x7bc208`
pub const NOT_ALLOWED: &str = "quote token not allowed";
/// `0x7bc24b`
pub const NOT_ENABLED: &str = "quote token is not currently enabled";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuoteRefusal {
    /// [`TAG_NOT_ELIGIBLE`]
    NotEligible,
    /// [`TAG_TEXT`] with one of the texts above.
    Text(&'static str),
}

/// The token row as `0x3c497c0` reads it: wei decimals (row `+0x49`), the spot pairs listed
/// for the token (row `+0x58`/`+0x60`) and the deployer trading fee share (row `+0x118`).
#[derive(Clone, Copy, Debug)]
pub struct QuoteCandidate<'a> {
    pub wei_decimals: u8,
    pub linked_spots: &'a [usize],
    pub deployer_trading_fee_share: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuoteTokenState {
    /// SpotMeta `+0x2e8` (exchange `+0x378`): 0 enabled, 1 disabled.
    pub status: BTreeMap<usize, u8>,
    /// SpotMeta `+0x2c8`: the 12 bytes given when the token was first enabled.
    pub first_enabled: BTreeMap<usize, [u8; 12]>,
}

impl QuoteTokenState {
    /// `0x3c497c0`. `row` is `None` for a token past the rows; `spot_quotes` is the quote
    /// token of each spot pair (pair `+8`). `Err` is a #115 panic.
    pub fn enable(
        &mut self,
        token: usize,
        row: Option<QuoteCandidate<'_>>,
        spot_quotes: &[usize],
        sample: [u8; 12],
        allow_disabled: bool,
    ) -> Result<Result<(), QuoteRefusal>, String> {
        // `cmp rdx, [rsi+0x28]` at 0x3c497d6 (l1/src/spot_meta.rs:119:33)
        let Some(row) = row else {
            return Err(format!("quote token {token} past the token rows"));
        };
        if row.wei_decimals != 8 {
            return Ok(Err(QuoteRefusal::NotEligible));
        }
        // The listed pairs in order until one is quoted in USDC; an index past the pairs
        // panics only when it is reached (l1/src/spot_meta.rs:590:25).
        let mut usdc_pair = false;
        for &spot in row.linked_spots {
            let quote = spot_quotes.get(spot).ok_or_else(|| format!("spot {spot} past the pairs"))?;
            if *quote == 0 {
                usdc_pair = true;
                break;
            }
        }
        if !usdc_pair {
            return Ok(Err(QuoteRefusal::NotEligible));
        }
        if row.deployer_trading_fee_share != 0 {
            return Ok(Err(QuoteRefusal::Text(FEE_SHARE_NOT_ZERO)));
        }
        // 0x3c49968: a present nonzero status refuses unless the caller overrides.
        if !allow_disabled && self.status.get(&token).is_some_and(|&status| status != 0) {
            return Ok(Err(QuoteRefusal::Text(NOT_ALLOWED)));
        }
        // 0x3c499aa: 0x3cd8900(map, token, 0) overwrites or inserts.
        self.status.insert(token, 0);
        // 0x3c49d57: 0x3f19b30 inserts only for a vacant key.
        self.first_enabled.entry(token).or_insert(sample);
        Ok(Ok(()))
    }

    /// `0x2c53550` up to its cancel loop: the spot pairs quoted in the token, whose orders
    /// #115 then cancels (`0x2c536f0`). hl-node has no spot books, so only the list is returned.
    pub fn disable(&mut self, token: usize, spot_quotes: &[usize]) -> Result<Vec<usize>, QuoteRefusal> {
        if token == 0 {
            return Err(QuoteRefusal::NotEligible);
        }
        // 0x2c5365f: absent or exactly 1 is refused.
        if self.status.get(&token).is_none_or(|&status| status == 1) {
            return Err(QuoteRefusal::Text(NOT_ENABLED));
        }
        self.status.insert(token, 1);
        // 0x235feb0
        Ok(spot_quotes.iter().enumerate().filter(|&(_, &quote)| quote == token).map(|(spot, _)| spot).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATES: &str = include_str!("../../../research/work-items/RE-004-i3908-quote-token-status/states.tsv");
    const CASES: &str = include_str!("../../../research/work-items/RE-004-i3908-quote-token-status/cases.tsv");

    struct Row {
        wei: u8,
        linked: Vec<usize>,
        fee: u64,
    }

    fn list(text: &str) -> Vec<usize> {
        text.split(',').filter(|_| text != "-").map(|x| x.parse().unwrap()).collect()
    }

    fn hex12(text: &str) -> [u8; 12] {
        std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
    }

    fn rows<'a>(text: &'a str) -> impl Iterator<Item = (u64, &'a str)> {
        text.split(',').filter(move |_| text != "-").map(|kv| kv.split_once('=').unwrap()).map(|(k, v)| (k.parse().unwrap(), v))
    }

    fn parse() -> (Vec<Row>, Vec<usize>, BTreeMap<&'static str, &'static str>) {
        let mut sections = STATES.split("\n\n");
        let tokens = sections.next().unwrap().lines().skip(1).map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            Row { wei: f[2].parse().unwrap(), linked: list(f[3]), fee: f[4].parse().unwrap() }
        });
        let quotes = sections.next().unwrap().lines().skip(1).map(|line| line.split('\t').nth(2).unwrap().parse().unwrap());
        let maps = sections.flat_map(|s| s.lines().skip(1)).map(|line| line.split_once('\t').unwrap());
        (tokens.collect(), quotes.collect(), maps.collect())
    }

    fn show(state: &QuoteTokenState) -> (String, String) {
        let status: Vec<String> = state.status.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let samples: Vec<String> = state
            .first_enabled
            .iter()
            .map(|(k, v)| format!("{k}={}", v.iter().map(|b| format!("{b:02x}")).collect::<String>()))
            .collect();
        let or_dash = |v: Vec<String>| if v.is_empty() { "-".to_string() } else { v.join(",") };
        (or_dash(status), or_dash(samples))
    }

    /// 1,426 runs of #115's `0x3c497c0` (enable) and `0x2c53550` (disable) over deque and
    /// B-tree forms of both maps: hl-node must answer the same tag and text, panic where #115
    /// panics, leave the same `quote_token_to_status` and first-enabled values, and name the
    /// pairs whose orders #115 goes on to cancel.
    #[test]
    fn quote_token_status_is_written_as_0x3c497c0_and_0x2c53550() {
        let (tokens, quotes, maps) = parse();
        let mut counts = BTreeMap::<String, usize>::new();
        for line in CASES.lines().skip(1) {
            let f: Vec<&str> = line.split('\t').collect();
            let mut state = QuoteTokenState {
                status: rows(maps[f[1]]).map(|(k, v)| (k as usize, v.parse().unwrap())).collect(),
                first_enabled: rows(maps[f[3]]).map(|(k, v)| (k as usize, hex12(v))).collect(),
            };
            let token: u64 = f[6].parse().unwrap();
            let token = usize::try_from(token).unwrap();
            let context = format!("case {}: {} {} {} {}", f[0], f[1], f[3], f[5], f[6]);
            let outcome = if f[5] == "enable" {
                let row = tokens.get(token).map(|r| QuoteCandidate {
                    wei_decimals: r.wei,
                    linked_spots: &r.linked,
                    deployer_trading_fee_share: r.fee,
                });
                match state.enable(token, row, &quotes, hex12(f[13]), f[7] == "1") {
                    Err(_) => "panic".to_string(),
                    Ok(Ok(())) => "0x1a2".to_string(),
                    Ok(Err(QuoteRefusal::NotEligible)) => format!("{TAG_NOT_ELIGIBLE:#x}"),
                    Ok(Err(QuoteRefusal::Text(text))) => format!("{TAG_TEXT:#x}:{text}"),
                }
            } else {
                match state.disable(token, &quotes) {
                    Ok(spots) if spots.is_empty() => "0x1a2".to_string(),
                    Ok(spots) => format!("stop:pairs={}", spots.iter().map(usize::to_string).collect::<Vec<_>>().join(",")),
                    Err(QuoteRefusal::NotEligible) => format!("{TAG_NOT_ELIGIBLE:#x}"),
                    Err(QuoteRefusal::Text(text)) => format!("{TAG_TEXT:#x}:{text}"),
                }
            };
            if f[8].starts_with("panic:") {
                assert_eq!(outcome, "panic", "{context}");
            } else {
                assert_eq!(outcome, f[8], "{context}");
                assert_eq!(show(&state), (f[10].to_string(), f[12].to_string()), "{context}");
            }
            *counts.entry(format!("{} {}", f[5], outcome.split(':').next().unwrap())).or_default() += 1;
        }
        let total: usize = counts.values().sum();
        assert_eq!(total, 1426, "{counts:?}");
        assert_eq!(counts["enable 0x1a2"], 252, "{counts:?}");
        assert_eq!(counts["disable stop"], 9, "{counts:?}");
    }
}

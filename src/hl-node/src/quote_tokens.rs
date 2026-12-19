//! `quote_token_to_status`: which spot tokens are quote tokens, and so may pay the fee for a
//! new account in a `spotSend` (`0x2bfc4e0`, status 0). Evidence:
//! `research/work-items/RE-004-i3908-quote-token-status`.
//!
//! #115 writes it in two places. `0x3c497c0` (SpotMeta, slot `0x64e7cc8`) enables a token, from
//! spotDeploy's `enableQuoteToken` arm (`0x2c52d30`, no override) and from `0x28cf50e` (with
//! the override). `0x2c53550` is spotDeploy's `disableQuoteToken` arm. Both keep a second map at
//! SpotMeta `+0x2c8` from the token to the 12 bytes the caller copies from exchange `+0x60`
//! (inferred to be the block time); the first value is kept.
//!
//! [`QuoteTokenState::enable_arm`] adds the checks `0x2c52d30` makes before it calls
//! `0x3c497c0` (`research/work-items/RE-004-i3908-quote-token-enable-arm`).

use exchange::stake_requirement::StakeRequirement;
use std::collections::{BTreeMap, BTreeSet};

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

/// `0x2c52d5a`: exchange `+0x80` is zero (the meaning of that byte is not established).
pub const TAG_ARM_FLAG_UNSET: u16 = 0x10a;
/// `0x2c59480`'s answer that lets the arm go on.
pub const TAG_OK: u16 = 0x1a2;
/// `0x60e4ab`
pub const MUST_HAVE_USDC_PAIR: &str = "quote token must have USDC pair";
/// `0x60e489`
pub const AT_MOST_ONE: &str = "can deploy at most one quote token";
/// `0x60e46a`
pub const EMPTY_BOOK_SIDE: &str = "quote token has empty book side";
/// `0x458280`
pub const PRICE_TOO_FAR: &str = "quote token price too far from 1";
/// `0x4592d8` and `0x458fe8`: price / scale - 1 must lie in [-0.2, 0.2].
pub const PRICE_BAND: f64 = 0.2;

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

/// A refusal of `0x2c52d30`: one of [`QuoteRefusal`] (its own texts are [`TAG_TEXT`] texts,
/// and `0x3c497c0`'s refusals pass through), or a bare tag ([`TAG_ARM_FLAG_UNSET`], or the
/// stake requirement's answer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArmRefusal {
    Quote(QuoteRefusal),
    Tag(u16),
}

/// A token row as `0x2c52d30` and its callees read it.
#[derive(Clone, Copy, Debug)]
pub struct QuoteRow<'a> {
    /// row `+0x48`
    pub sz_decimals: u8,
    /// row `+0x49`
    pub wei_decimals: u8,
    /// row `+0x58`/`+0x60`
    pub linked_spots: &'a [usize],
    /// row `+0x118`
    pub deployer_trading_fee_share: u64,
}

/// What `0x2c52d30` reads besides the two quote maps.
#[derive(Clone, Copy, Debug)]
pub struct EnableArmInputs<'a> {
    /// exchange `+0x80`
    pub flag: bool,
    /// SpotMeta token rows (`+0x20`/`+0x28`)
    pub rows: &'a [QuoteRow<'a>],
    /// the quote token of each spot pair (pair `+8`)
    pub spot_quotes: &'a [usize],
    /// The quote tokens of pairs that the sender deployed: `0x451eae0` then `0x22c08f0`, the
    /// selection of `exchange::stake_requirement::spot_quote_stake_entries`.
    pub sender_quote_tokens: &'a BTreeSet<usize>,
    /// The best key of side A and side B of each book (`0x22f6600` on book `+0xa8`; 0 for an
    /// empty side); one entry per book (exchange `+0x3ae0`/`+0x3ae8`).
    pub books: &'a [(u64, u64)],
    /// exchange `+0x60`/`+0x68`, passed to `0x3c497c0`
    pub time: [u8; 12],
}

/// `0x3c49360`: 10^(USDC wei decimals - the token's sz decimals); `Err` is a #115 panic.
fn price_scale(rows: &[QuoteRow<'_>], token: usize) -> Result<u64, String> {
    let usdc = rows.first().ok_or("no token rows (l1/src/spot_meta.rs:119:33)")?.wei_decimals;
    let digits = usdc
        .checked_sub(rows[token].sz_decimals)
        .ok_or("sz decimals above USDC's wei decimals (l1/src/spot_meta.rs:1055:9)")?;
    10u64.checked_pow(u32::from(digits)).ok_or_else(|| "scale overflows (l1/src/spot_meta.rs:1074:69)".to_string())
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

    /// spotDeploy's `enableQuoteToken` arm `0x2c52d30`: its own checks, then [`Self::enable`].
    /// `stake` is `0x2c59480` for the sender, given `Some(SpotQuoteToken)` unless the token
    /// is already one of the sender's quote tokens; `price` is the pair's spot price (slot
    /// `0x64e4e90`), asked once before each side's band test. `Err` is a #115 panic.
    #[allow(clippy::neg_cmp_op_on_partial_ord)] // an unordered deviation refuses, as ucomisd/jae
    pub fn enable_arm(
        &mut self,
        token: usize,
        input: &EnableArmInputs<'_>,
        allow_disabled: bool,
        stake: impl FnOnce(Option<StakeRequirement>) -> u16,
        mut price: impl FnMut(usize) -> u64,
    ) -> Result<Result<(), ArmRefusal>, String> {
        let text = |t| Ok(Err(ArmRefusal::Quote(QuoteRefusal::Text(t))));
        if !input.flag {
            return Ok(Err(ArmRefusal::Tag(TAG_ARM_FLAG_UNSET)));
        }
        // 0x2c52d7a (l1/src/spot_meta.rs:119:33)
        let row = input.rows.get(token).ok_or_else(|| format!("quote token {token} past the token rows"))?;
        // 0x2c52dd0: the first listed pair quoted in USDC (590:25 past the pairs)
        let mut usdc_spot = None;
        for &spot in row.linked_spots {
            let quote = input.spot_quotes.get(spot).ok_or_else(|| format!("spot {spot} past the pairs"))?;
            if *quote == 0 {
                usdc_spot = Some(spot);
                break;
            }
        }
        let Some(spot) = usdc_spot else {
            return text(MUST_HAVE_USDC_PAIR);
        };
        // 0x2c52ee8: 0x243eea0 removes the token, then the set must be empty.
        let mut others = input.sender_quote_tokens.clone();
        let removed = others.remove(&token);
        if !others.is_empty() {
            return text(AT_MOST_ONE);
        }
        // 0x2c52f3f: additional = 3 * removed + 1 (4 is None)
        let tag = stake((!removed).then_some(StakeRequirement::SpotQuoteToken));
        if tag != TAG_OK {
            return Ok(Err(ArmRefusal::Tag(tag)));
        }
        // 0x2c52f68 (l1/src/books.rs:14:16)
        let &(side_a, side_b) = input.books.get(spot).ok_or_else(|| format!("spot {spot} past the books"))?;
        // (price / scale) + -1.0 in f64, compared with 0.2 (unordered refuses) and -0.2
        let mut deviation = |spot| -> Result<f64, String> {
            let px = price(spot);
            Ok(px as f64 / price_scale(input.rows, token)? as f64 + -1.0)
        };
        if side_a == 0 {
            return text(EMPTY_BOOK_SIDE);
        }
        if !(PRICE_BAND >= deviation(spot)?) {
            return text(PRICE_TOO_FAR);
        }
        if side_b == 0 {
            return text(EMPTY_BOOK_SIDE);
        }
        if !(deviation(spot)? >= -PRICE_BAND) {
            return text(PRICE_TOO_FAR);
        }
        let candidate = QuoteCandidate {
            wei_decimals: row.wei_decimals,
            linked_spots: row.linked_spots,
            deployer_trading_fee_share: row.deployer_trading_fee_share,
        };
        Ok(self.enable(token, Some(candidate), input.spot_quotes, input.time, allow_disabled)?.map_err(ArmRefusal::Quote))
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

    const ARM_STATES: &str = include_str!("../../../research/work-items/RE-004-i3908-quote-token-enable-arm/states.tsv");
    const ARM_CASES: &str = include_str!("../../../research/work-items/RE-004-i3908-quote-token-enable-arm/cases.tsv");

    /// 2,040 runs of #115's `0x2c52d30` (RE-004-i3908-quote-token-enable-arm): hl-node must
    /// answer the same refusal or panic, ask the stake requirement for the same sender and
    /// additional requirement, ask the price of the same pairs, and leave the same maps. The
    /// sender's quote tokens come from `exchange::stake_requirement::spot_quote_stake_entries`.
    #[test]
    fn enable_arm_checks_as_0x2c52d30() {
        use exchange::assets::{SpotPairMeta, Token};
        use exchange::stake_requirement::{spot_quote_stake_entries, Chain, SpotStakeToken};
        use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};
        const EPOCH: u64 = (1 << 33) + 13;
        let sections: Vec<&str> = ARM_STATES.split("\n\n").collect();
        let body = |i: usize| sections[i].lines().skip(1).map(|l| l.split('\t').collect::<Vec<_>>()).collect::<Vec<_>>();
        let tokens = body(0);
        let linked: Vec<Vec<usize>> = tokens.iter().map(|f| list(f[4])).collect();
        let base_pairs: Vec<(u64, usize)> = body(1).iter().map(|f| (f[1].parse().unwrap(), f[2].parse().unwrap())).collect();
        let extra: BTreeMap<&str, (u64, usize)> = body(2).iter().map(|f| (f[0], (f[1].parse().unwrap(), f[2].parse().unwrap()))).collect();
        let users: BTreeMap<&str, [u8; 20]> = body(3)
            .iter()
            .map(|f| (f[0], std::array::from_fn(|i| u8::from_str_radix(&f[1][2 * i..2 * i + 2], 16).unwrap())))
            .collect();
        let states: BTreeMap<&str, Vec<&str>> = body(4).into_iter().map(|f| (f[0], f)).collect();
        let rows: Vec<QuoteRow> = tokens
            .iter()
            .zip(&linked)
            .map(|(f, linked)| QuoteRow {
                sz_decimals: f[2].parse().unwrap(),
                wei_decimals: f[3].parse().unwrap(),
                linked_spots: linked,
                deployer_trading_fee_share: f[5].parse().unwrap(),
            })
            .collect();
        let mut counts = BTreeMap::<String, usize>::new();
        for line in ARM_CASES.lines().skip(1) {
            let f: Vec<&str> = line.split('\t').collect();
            let st = &states[f[1]];
            let (user_name, books_kind, chain, rename) = (st[1], st[3], st[4], st[5]);
            let user = users[user_name];
            let mut pairs = base_pairs.clone();
            pairs.extend(list_names(st[2]).iter().map(|e| extra[e]));
            let spot_quotes: Vec<usize> = pairs.iter().map(|p| p.1).collect();
            // the sender's quote tokens, as the stake requirement selects them
            let names: Vec<&str> = tokens.iter().map(|t| if rename != "-" && (t[1] == "AQ" || t[1] == "DQ") { rename } else { t[1] }).collect();
            let stake_tokens: Vec<SpotStakeToken<'_, u64>> = tokens
                .iter()
                .zip(&names)
                .map(|(t, name)| SpotStakeToken { name, deployer: (t[6] != "-").then(|| users[t[6]]), disabled: None, disabled_at_secs: None })
                .collect();
            let universe: Vec<SpotPairMeta> =
                pairs.iter().map(|&(base, quote)| SpotPairMeta { base: Token(base), quote: Token(quote as u64) }).collect();
            let mut validators = SnapshotStore::new(EPOCH);
            if st[8] == "1" {
                validators.insert_snapshot(EpochSnapshot {
                    epoch: EPOCH,
                    entries: vec![ValidatorEntry { key: [0; 32], signer: user, hot_address: [0; 20], stake: 0 }],
                });
            }
            let chain = [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet][chain.parse::<usize>().unwrap()];
            let sender_quote_tokens: BTreeSet<usize> = spot_quote_stake_entries(chain, user, &universe, &stake_tokens, &validators)
                .unwrap()
                .into_keys()
                .map(|t| t.0 as usize)
                .collect();
            let level = |key: i64| key.unsigned_abs();
            let sides = match books_kind {
                "a_empty" => (0, 6),
                "b_empty" => (5, 0),
                "a_zero" => (level(0), 6),
                "neg" => (level(-5), level(-6)),
                _ => (5, 6),
            };
            let books = vec![sides; if books_kind == "short" { 8 } else { pairs.len() }];
            let input = EnableArmInputs {
                flag: st[6] == "1",
                rows: &rows,
                spot_quotes: &spot_quotes,
                sender_quote_tokens: &sender_quote_tokens,
                books: &books,
                time: hex12(f[12]),
            };
            let mut state = QuoteTokenState {
                status: rows_kv(st[7]).map(|(k, v)| (k as usize, v.parse().unwrap())).collect(),
                first_enabled: BTreeMap::new(),
            };
            let token: usize = f[2].parse().unwrap();
            let price: u64 = f[4].parse().unwrap();
            let stake_tag = u16::from_str_radix(f[5].trim_start_matches("0x"), 16).unwrap();
            let mut stake_call = "-".to_string();
            let mut asked = Vec::new();
            let result = state.enable_arm(
                token,
                &input,
                false,
                |additional| {
                    stake_call = format!("{user_name}/{}", additional.map_or(4, |r| r as u8));
                    stake_tag
                },
                |spot| {
                    asked.push(spot.to_string());
                    price
                },
            );
            let context = format!("case {}: {} token {} price {} stake {}", f[0], f[1], f[2], f[3], f[5]);
            let outcome = match result {
                Err(_) => "panic".to_string(),
                Ok(Ok(())) => "enabled".to_string(),
                Ok(Err(ArmRefusal::Tag(tag))) => format!("{tag:#x}"),
                Ok(Err(ArmRefusal::Quote(QuoteRefusal::NotEligible))) => format!("{TAG_NOT_ELIGIBLE:#x}"),
                Ok(Err(ArmRefusal::Quote(QuoteRefusal::Text(t)))) => format!("{TAG_TEXT:#x}:{t}"),
            };
            if f[6].starts_with("panic:") {
                assert_eq!(outcome, "panic", "{context}");
            } else {
                assert_eq!(outcome, f[6], "{context}");
                assert_eq!(show(&state), (f[10].to_string(), f[11].to_string()), "{context}");
            }
            assert_eq!(stake_call, f[7], "{context}");
            let asked = if asked.is_empty() { "-".to_string() } else { asked.join(",") };
            assert_eq!(asked, f[8], "{context}");
            *counts.entry(outcome.split(':').next().unwrap().to_string()).or_default() += 1;
        }
        assert_eq!(counts.values().sum::<usize>(), 2040, "{counts:?}");
        assert_eq!(counts["enabled"], 106, "{counts:?}");
    }

    fn list_names(text: &str) -> Vec<&str> {
        text.split(',').filter(|_| text != "-").collect()
    }

    fn rows_kv(text: &str) -> impl Iterator<Item = (u64, &str)> {
        rows(text)
    }
}

//! What the HyperEVM read precompiles find during `eth_call` and `eth_estimateGas`: the state of the
//! node, as in #115 (`0x433dc40`, `RE-012-i11361-simulation-reads`). `0x0801` (`0x38e4880`), `0x0803`
//! (`0x38df640`), `0x0804` (`0x38e1760`), `0x0805` (`0x38e7c90`), `0x0806` (`0x38e76f0`), `0x0807`
//! (`0x38e8e40`), `0x0809` (`0x38e3b40`) and `0x0810` (`0x38e3cf0`) are answered here
//! (`RE-011-i3918-node-state-reads`).

use std::cell::Cell;

use evm::ReadPrecompileProvider;
use evm::system::IntegerReadInput;

use super::NodeEngine;
use crate::delegation;

/// The first asset number of outcomes in `0x0801`.
const OUTCOMES: u64 = 100_000_000;

pub(crate) struct ReadPrecompiles<'a> {
    engine: &'a NodeEngine,
    /// A read that this node has no answer to, which #115 would have answered.
    missing: Cell<bool>,
}

impl<'a> ReadPrecompiles<'a> {
    pub(crate) fn new(engine: &'a NodeEngine) -> Self {
        Self { engine, missing: Cell::new(false) }
    }

    pub(crate) fn missing(&self) -> bool {
        self.missing.get()
    }

    /// Total, hold and entry notional.
    fn spot_balance(&self, user: &[u8; 20], asset: u64) -> Result<Option<[u64; 3]>, String> {
        let outcome = u32::try_from(asset).is_ok() && asset >= OUTCOMES && (asset - OUTCOMES) % 10 <= 1;
        if outcome {
            return Ok(None);
        }
        let spot = &self.engine.ledgers.spot;
        let token = usize::try_from(asset).ok().filter(|token| *token < spot.tokens.len());
        let token = token.ok_or("Invalid token")?;
        let row = spot.user_states.get(user).and_then(|rows| rows.get(&token));
        Ok(Some(row.map_or([0; 3], |row| [row.total, row.hold, row.entry_ntl])))
    }

    /// `0x0804`: an array of (validator, wei, lock time in milliseconds), in the order of the validators.
    /// Without a stake it is empty. Unlike the reply to `delegations` it needs no native token.
    fn delegations(&self, user: &[u8; 20]) -> Vec<u8> {
        let rows: Vec<_> = delegation::stakes(&self.engine.ledgers.delegations, user).collect();
        let mut out = words([0x20, rows.len() as u64]);
        for (validator, wei, until) in rows {
            out.extend([0; 12]);
            out.extend(validator);
            out.extend(words([wei, until]));
        }
        out
    }

    /// Mark (`0x0806`) or oracle (`0x0807`) price of one perp asset of the first
    /// DEX, in the price units stored on its market row. An asset naming another
    /// DEX, or past the last market, is out of range, as in the snapshot reader.
    /// Without any market the perp state is not loaded and there is no answer.
    fn perp_price(&self, suffix: u16, asset: u32) -> Result<Option<u64>, String> {
        let markets = &self.engine.ledgers.perps.markets;
        if markets.is_empty() {
            return Ok(None);
        }
        let market = (asset < 10_000)
            .then(|| markets.get(asset as usize))
            .flatten()
            .ok_or_else(|| format!("Asset {asset} is out of range."))?;
        Ok(Some(if suffix == 0x0806 { market.mark_px } else { market.oracle_px }))
    }

    /// The reply, or `None` if this node lacks the state for it.
    fn answer(&self, suffix: u16, input: &[u8], integer: Option<IntegerReadInput>) -> Result<Option<Vec<u8>>, String> {
        let engine = self.engine;
        let user = || input[12..32].try_into().expect("an address that was decoded before");
        // A state file gives only the height and some users. The balances, stakes and prices are not taken from it.
        if engine.started().is_some() && !matches!(suffix, 0x0809 | 0x0810) {
            return Ok(None);
        }
        Ok(match (suffix, integer) {
            (0x0801, Some(IntegerReadInput::AddressAndValue(user, asset))) => self.spot_balance(&user, asset)?.map(words),
            (0x0803, _) => {
                crate::clearinghouse_state::withdrawable_of(&engine.ledgers.perps, &user()).ok().map(|wei| words([wei]))
            }
            (0x0804, _) => Some(self.delegations(&user())),
            (0x0805, _) => Some(words(engine.delegator_wei(&user()))),
            (0x0806 | 0x0807, Some(IntegerReadInput::Index(asset))) => self.perp_price(suffix, asset)?.map(|px| words([px])),
            (0x0809, _) => Some(words([engine.latest_height()])),
            (0x0810, _) => engine.has_user_row(&user()).map(|exists| words([exists.into()])),
            _ => None,
        })
    }
}

/// Unsigned ABI words.
fn words<const N: usize>(values: [u64; N]) -> Vec<u8> {
    values.into_iter().flat_map(|value| [[0; 24].as_slice(), &value.to_be_bytes()].concat()).collect()
}

impl ReadPrecompileProvider for ReadPrecompiles<'_> {
    fn query_read_precompile(
        &self,
        suffix: u16,
        input: &[u8],
        integer: Option<IntegerReadInput>,
    ) -> Result<Vec<u8>, String> {
        self.answer(suffix, input, integer)?.ok_or_else(|| {
            self.missing.set(true);
            format!("read precompile 0x{suffix:04x} is not available")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
    use evm::{ReadPrecompileOutput, dispatch_read_precompile};
    use global_constants::ChainName;
    use node115_staking::delegation::UserDelegation;
    use node115_staking::JailingTime;

    const VECTORS: &str =
        include_str!("../../../../research/work-items/RE-012-i11361-simulation-reads/vectors.tsv");

    fn user() -> [u8; 20] {
        std::array::from_fn(|n| n as u8 + 1)
    }

    /// The states of the packet's `verify.py`. There the height is any word; here it is that of the engine.
    fn engine(name: &str, dir: &std::path::Path) -> NodeEngine {
        let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, dir).unwrap();
        let ledgers = &mut engine.ledgers;
        let token = SpotTokenSpec { name: "T".into(), sz_decimals: 0, wei_decimals: 8 };
        ledgers.spot.tokens = vec![token; if name == "empty" { 1 } else { 3 }];
        ledgers.spot.user_states.clear();
        if name == "empty" {
            return engine;
        }
        ledgers.perps.balances.insert(user(), 123_456);
        let spot = ledgers.spot.user_states.entry(user()).or_default();
        let (free, stakes) = match name {
            "no balances" => (None, [None; 2]),
            "pending over free" => (Some(200), [Some(40), Some(2)]),
            "stakes over 64 bits" => (Some(1_000), [Some(u64::MAX), Some(1)]),
            _ => (Some(1_000), [Some(40), Some(2)]),
        };
        if name != "no balances" {
            spot.insert(0, SpotBalance { total: 5_000, hold: 700, entry_ntl: 0 });
            spot.insert(2, SpotBalance { total: 1 << 63, hold: 1, entry_ntl: 9 });
        }
        ledgers.withdrawals.user_balances.extend(free.map(|wei| (user(), wei)));
        if name != "no pending" {
            let pending = ledgers.withdrawals.pending_by_user.entry(user()).or_default();
            (pending.pending_wei, pending.pending_count) = (300, 2);
        }
        for (validator, amount) in stakes.into_iter().enumerate() {
            let stake = amount.map(|amount| UserDelegation { amount, locked_until: JailingTime::EPOCH });
            let rows = ledgers.delegations.user_delegations.entry(user()).or_default();
            rows.extend(stake.map(|stake| ([validator as u8; 20], stake)));
        }
        engine
    }

    #[test]
    fn reads_find_what_they_find_in_115() {
        let dir = std::env::temp_dir().join(format!("hl-read-precompiles-{}", std::process::id()));
        let mut compared = 0;
        let mut last = (String::new(), None);
        for (n, line) in VECTORS.lines().skip(1).enumerate() {
            let row: Vec<_> = line.split('\t').collect();
            if last.0 != row[0] {
                let dir = dir.join(n.to_string());
                std::fs::create_dir_all(&dir).unwrap();
                last = (row[0].to_string(), Some(engine(row[0], &dir)));
            }
            let engine = last.1.as_ref().unwrap();
            let suffix = u16::from_str_radix(&row[1][2..], 16).unwrap();
            let input = hex(row[2]);
            let reads = ReadPrecompiles::new(engine);
            let got = dispatch_read_precompile(suffix, &input, row[3].parse().unwrap(), &reads);
            let want = match row[4] {
                "ok" => ReadPrecompileOutput::Ok {
                    gas_used: row[6].parse().unwrap(),
                    bytes: match suffix {
                        0x0809 => [&[0; 24][..], &engine.latest_height().to_be_bytes()].concat(),
                        _ => hex(row[5]),
                    },
                },
                "out of gas" => ReadPrecompileOutput::OutOfGas,
                text => ReadPrecompileOutput::Error(text.into()),
            };
            assert_eq!(got, want, "{line}");
            assert!(!reads.missing(), "{line}");
            compared += 1;
        }
        assert_eq!(compared, 178);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mark_and_oracle_reads_answer_from_the_market_row() {
        let dir = std::env::temp_dir().join(format!("hl-read-prices-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut engine = engine("full", &dir);
        for suffix in [0x0806, 0x0807] {
            let reads = ReadPrecompiles::new(&engine);
            let got = dispatch_read_precompile(suffix, &[0; 32], 1_000_000, &reads);
            assert!(matches!(got, ReadPrecompileOutput::Error(_)) && reads.missing(), "{suffix:#x} {got:?}");
        }
        engine.ledgers.perps.markets.push(crate::perp_ledger::PerpMarket {
            name: "BTC".into(),
            sz_decimals: 5,
            margin_table: 50,
            oracle_px: 9_700_000,
            mark_px: 9_800_000,
        });
        let word = |asset: u32| {
            let mut input = [0; 32];
            input[28..].copy_from_slice(&asset.to_be_bytes());
            input
        };
        for (suffix, price) in [(0x0806, 9_800_000u64), (0x0807, 9_700_000)] {
            let reads = ReadPrecompiles::new(&engine);
            let got = dispatch_read_precompile(suffix, &word(0), 1_000_000, &reads);
            let bytes = [&[0; 24][..], &price.to_be_bytes()].concat();
            assert_eq!(got, ReadPrecompileOutput::Ok { gas_used: 3112, bytes }, "{suffix:#x}");
            assert!(!reads.missing(), "{suffix:#x}");
            for asset in [1, 10_000] {
                let reads = ReadPrecompiles::new(&engine);
                let got = dispatch_read_precompile(suffix, &word(asset), 1_000_000, &reads);
                let error = format!("Asset {asset} is out of range.");
                assert_eq!(got, ReadPrecompileOutput::Error(error), "{suffix:#x} {asset}");
                assert!(!reads.missing(), "{suffix:#x} {asset}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_read_without_state_is_reported() {
        let dir = std::env::temp_dir().join(format!("hl-read-missing-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = engine("full", &dir);
        let mut input = [0; 64];
        input[60..].copy_from_slice(&100_000_001u32.to_be_bytes());
        // An outcome asset, the vaults, and a token record.
        for (suffix, input) in [(0x0801, &input[..]), (0x0802, &[0; 64]), (0x080c, &[0; 32])] {
            let reads = ReadPrecompiles::new(&engine);
            let got = dispatch_read_precompile(suffix, input, 1_000_000, &reads);
            assert!(matches!(got, ReadPrecompileOutput::Error(_)) && reads.missing(), "{suffix:#x} {got:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn hex(text: &str) -> Vec<u8> {
        let digits = text.trim_start_matches('-').as_bytes();
        digits.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect()
    }
}

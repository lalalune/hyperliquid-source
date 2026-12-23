//! What the HyperEVM read precompiles find during `eth_call` and `eth_estimateGas`: the state of the
//! node, as in #115 (`0x433dc40`, `RE-012-i11361-simulation-reads`). `0x0801` (`0x38e4880`), `0x0803`
//! (`0x38df640`), `0x0805` (`0x38e7c90`) and `0x0809` (`0x38e3b40`) are answered here.

use std::cell::Cell;

use evm::ReadPrecompileProvider;
use evm::system::IntegerReadInput;

use super::NodeEngine;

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
}

impl ReadPrecompileProvider for ReadPrecompiles<'_> {
    fn query_read_precompile(
        &self,
        suffix: u16,
        input: &[u8],
        integer: Option<IntegerReadInput>,
    ) -> Result<Vec<u8>, String> {
        let user = || input[12..32].try_into().expect("an address that was decoded before");
        let words = match (suffix, integer) {
            (0x0801, Some(IntegerReadInput::AddressAndValue(user, asset))) => {
                self.spot_balance(&user, asset)?.map(Vec::from)
            }
            (0x0803, _) => {
                crate::clearinghouse_state::withdrawable_of(&self.engine.ledgers.perps, &user()).ok().map(|wei| vec![wei])
            }
            (0x0805, _) => Some(self.engine.delegator_wei(&user()).into()),
            (0x0809, _) => Some(vec![self.engine.latest_height()]),
            _ => None,
        };
        let Some(words) = words else {
            self.missing.set(true);
            return Err(format!("read precompile 0x{suffix:04x} is not available"));
        };
        Ok(words.into_iter().flat_map(|word| [[0; 24].as_slice(), &word.to_be_bytes()].concat()).collect())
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
    fn a_read_without_state_is_reported() {
        let dir = std::env::temp_dir().join(format!("hl-read-missing-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = engine("full", &dir);
        let mut input = [0; 64];
        input[60..].copy_from_slice(&100_000_001u32.to_be_bytes());
        for suffix in [0x0801, 0x0810] {
            let reads = ReadPrecompiles::new(&engine);
            let got = dispatch_read_precompile(suffix, &input, 1_000_000, &reads);
            assert!(matches!(got, ReadPrecompileOutput::Error(_)) && reads.missing(), "{suffix:#x} {got:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn hex(text: &str) -> Vec<u8> {
        let digits = text.trim_start_matches('-').as_bytes();
        digits.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect()
    }
}

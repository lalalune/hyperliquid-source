//! What #115 does with token 0 behind each block of the EVM: the comparison `0x2c70160` of what the
//! two sides hold, and what `0x2c71250` makes of it before the sends of the block reach the L1.
//!
//! Evidence: `research/work-items/RE-011-i3918-usdc-check`.

use action_wire::Address;
use evm::deposit_filter::DepositRecord;
use evm::u256::U256;
use evm::{EvmStateAdapter, ExecError, usdc_holdings};

use crate::l1_to_evm::L1ToEvm;

/// A unit of the ERC-20 token is 100 units of the L1.
const EXTRA_DECIMALS: i8 = -2;
const UNITS: U256 = U256([100, 0, 0, 0]);

/// A result of `0x2c70160`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Comparison {
    /// Token 0 has no contract.
    NoContract,
    /// The EVM gives no answer, or it holds less than it owes.
    Fails,
    /// What is left when all that is owed is paid.
    Rest(U256),
}

fn sum(rows: impl IntoIterator<Item = u64>) -> u64 {
    rows.into_iter().fold(0, u64::saturating_add)
}

impl L1ToEvm {
    /// `0x2c70160`. `spot` is the balance of the system address of token 0, `sends` what the block sends
    /// of it to the L1, and `delayed` what the actions in `action_delayer` will send from that address.
    pub(crate) fn compare_usdc(
        &self,
        evm: &mut EvmStateAdapter,
        chain: u8,
        spot: u64,
        sends: u64,
        delayed: u64,
    ) -> Result<Comparison, ExecError> {
        let Some(wallet) = self.contracts.get(&0) else {
            return Ok(Comparison::NoContract);
        };
        if wallet.extra_decimals != EXTRA_DECIMALS {
            return Ok(Comparison::Fails);
        }
        let reserve = self.aligned.get(&0).map(|token| &token.reserve);
        let Some((own, reserve)) = usdc_holdings::usdc_held(evm, chain, &wallet.address, reserve)? else {
            return Ok(Comparison::Fails);
        };
        let units = |wei: U256| wei.checked_mul(UNITS).unwrap_or(U256::MAX);
        let queued = self.erc20.iter().filter(|row| row.contract == wallet.address).fold(U256::ZERO, |sum, row| {
            sum.checked_add(row.wei).unwrap_or(U256::MAX)
        });
        let owed = sum(self.put.values().copied().chain([sends, delayed]));
        let rest = U256::from_u64(spot)
            .checked_add(units(own))
            .and_then(|held| held.checked_add(units(reserve)))
            .and_then(|held| held.checked_sub(U256::from_u64(self.usdc_limit)))
            .and_then(|held| held.checked_sub(U256::from_u64(owed)))
            .and_then(|held| held.checked_sub(units(queued)));
        Ok(rest.map_or(Comparison::Fails, Comparison::Rest))
    }

    /// `0x2c71250..0x2c71506`: a failed comparison stops token 0 for good, and while it is stopped its sends
    /// go to `put` and not to the L1.
    pub(crate) fn settle_usdc(&mut self, comparison: Comparison, sends: &mut Vec<DepositRecord>) {
        match comparison {
            Comparison::NoContract => {}
            Comparison::Fails => self.usdc_stopped = true,
            Comparison::Rest(rest) => {
                if self.highest_rest.checked_sub(rest).is_none() {
                    self.highest_rest = rest;
                }
            }
        }
        if self.usdc_stopped {
            for send in sends.extract_if(.., |send| send.token == 0) {
                let held = self.put.entry(send.user).or_default();
                *held = held.saturating_add(send.amount);
            }
        }
    }
}

/// The sends of token 0, as `0x2c71250` passes them to the comparison.
pub(crate) fn sent_usdc(sends: &[DepositRecord]) -> u64 {
    sum(sends.iter().filter(|send| send.token == 0).map(|send| send.amount))
}

#[cfg(test)]
mod tests {
    use super::*;
    use evm::system_transactions::Erc20Transfer;
    use evm::{EvmAccountRecord, keccak256};

    use crate::l1_to_evm::{Aligned, EvmContract};
    use crate::usd;

    const CASES: &str = include_str!("../../../research/work-items/RE-011-i3918-usdc-check/cases.tsv");

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    fn address(text: &str) -> Address {
        hex(text).try_into().unwrap()
    }

    fn rows(text: &str) -> Vec<Vec<&str>> {
        text.split(',').filter(|_| text != "-").map(|row| row.split(':').collect()).collect()
    }

    fn number(text: &str) -> U256 {
        text.bytes().fold(U256::ZERO, |sum, digit| {
            sum.wrapping_mul(U256::from_u64(10)).wrapping_add(U256::from_u64((digit - b'0').into()))
        })
    }

    fn records(text: &str) -> Vec<DepositRecord> {
        let row = |f: Vec<&str>| DepositRecord {
            context: [0; 32],
            token: f[0].parse().unwrap(),
            amount: f[1].parse().unwrap(),
            user: address(f[2]),
        };
        rows(text).into_iter().map(row).collect()
    }

    /// All runs of the target from the entry of `0x2c71250` to `0x2c71506`, with their contracts in the EVM.
    #[test]
    fn usdc_is_compared_as_in_0x2c70160() {
        let mut counts = std::collections::BTreeMap::<&str, usize>::new();
        for line in CASES.lines().skip(1) {
            let f: Vec<&str> = line.split('\t').collect();
            let (wallet, token) = (address(f[4]), address(f[5]));
            let mut evm = EvmStateAdapter::new();
            for (who, code) in [(wallet, f[8]), (token, f[9])] {
                let code = if code == "empty" { Vec::new() } else if code == "-" { continue } else { hex(code) };
                evm.set_account(who, EvmAccountRecord { nonce: 1, ..Default::default() });
                evm.set_contract(who, keccak256(&code), code);
            }
            for row in rows(f[10]) {
                let mut key = [0; 64];
                key[12..32].copy_from_slice(&address(row[0]));
                key[63] = 9;
                evm.sstore(token, keccak256(&key), number(row[1]).to_be_bytes());
            }
            evm.end_transaction();
            let contract = (f[3] != "-").then(|| EvmContract { address: wallet, extra_decimals: f[3].parse().unwrap() });
            let mut state = L1ToEvm {
                usdc_limit: f[11].parse().unwrap(),
                highest_rest: number(f[12]),
                usdc_stopped: f[13] == "1",
                contracts: contract.map(|contract| (0, contract)).into_iter().collect(),
                aligned: rows(f[6]).iter().map(|r| (r[0].parse().unwrap(), Aligned { reserve: address(r[1]), erc20: [0; 20] })).collect(),
                erc20: rows(f[14])
                    .iter()
                    .map(|r| Erc20Transfer {
                        wei: number(r[0]),
                        token: 0,
                        data: None,
                        system_address: [0; 20],
                        contract: address(r[1]),
                        user: [0; 20],
                    })
                    .collect(),
                put: rows(f[15]).iter().map(|r| (address(r[0]), r[1].parse().unwrap())).collect(),
                ..Default::default()
            };
            let home = if f[2] == "0" { usd::NATIVE_SYSTEM } else { usd::prefixed(0x20, 0) };
            let spot = rows(f[7]).iter().find(|r| address(r[0]) == home).map_or(0, |r| r[1].parse().unwrap());
            // `0x37c0340`: sends of token 0 by the system address, without amounts that no action may have.
            let delayed = sum(rows(f[16])
                .iter()
                .filter(|r| r[0] == "191" && r[1] == "0" && address(r[3]) == home)
                .map(|r| r[2].parse().unwrap())
                .filter(|&amount| amount < 0x0ccc_cccc_cccc_cccc));
            let mut sends = records(f[17]);
            let sent = sent_usdc(&sends);
            let got = state.compare_usdc(&mut evm, f[1].parse().unwrap(), spot, sent, delayed).unwrap();
            let want = match f[18] {
                "none" => Comparison::NoContract,
                "ok" => Comparison::Rest(number(f[19])),
                "failed" | "short" => Comparison::Fails,
                other => panic!("{other}"),
            };
            assert_eq!(got, want, "{line}");
            state.settle_usdc(got, &mut sends);
            assert_eq!((state.highest_rest, state.usdc_stopped), (number(f[20]), f[21] == "1"), "{line}");
            let put: Vec<(Address, u64)> = rows(f[22]).iter().map(|r| (address(r[0]), r[1].parse().unwrap())).collect();
            assert_eq!(state.put.into_iter().collect::<Vec<_>>(), put, "{line}");
            assert_eq!(sends, records(f[23]), "{line}");
            *counts.entry(f[18]).or_default() += 1;
        }
        assert_eq!(counts, [("failed", 75), ("none", 3), ("ok", 359), ("short", 228)].into());
    }
}

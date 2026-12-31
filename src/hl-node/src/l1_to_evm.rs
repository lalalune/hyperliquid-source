//! Transfers from the L1 to the EVM: the rows that `0x2bfd360` puts in `l1_to_evm_native_token_queue`
//! and `l1_to_evm_erc20_queue`, and what the sender pays for the gas of each.
//!
//! Evidence: `research/work-items/RE-011-i3918-l1-to-evm-queues`. The next EVM block runs the rows
//! (`evm::system_transactions`).

use std::collections::{BTreeMap, VecDeque};

use action_wire::Address;
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use evm::gas::{ActionFeeError, ActionFeeParent, action_gas_charge, limit_action_fee};
use evm::system_transactions::{Erc20Transfer, NativeTransfer, TransferData};
use evm::u256::U256;
use node115_base::bucket_guard::BucketGuard;

use crate::cum_ledger::{Move, Moves};
use crate::ledgers::{put, take};
use crate::multi_sig_users::MultiSigUsers;
use crate::spot_send::{self, QuoteTokens};
use crate::usd;

/// Token 0 may not pass the initial balance of its system address, or is stopped (`0x2bfdb2d`).
const TAG_USDC_LIMIT: u16 = 0x27;
const TAG_USDC_AMOUNT: u16 = 0x29;
const TAG_NOT_WHOLE: u16 = 0xbf;
const TAG_NO_NATIVE: u16 = 0x10a;
const TAG_NATIVE_WITH_DATA: u16 = 0x15d;
const TAG_NOT_ON_EVM: u16 = 0x15f;
const TAG_QUEUE_FULL: u16 = 0x161;
const TAG_GAS_LIMIT: u16 = 0x162;
const TAG_MULTI_SIG: u16 = 0x163;
const TAG_NO_PRICE: u16 = 0x176;
/// `0x2bfddd9`: token 0 comes from its contract, and the receiver sent less than that to the EVM.
const TAG_NOT_SENT_BEFORE: u16 = 0x17a;

const MAX_NATIVE_ROWS: usize = 3_000;
const MAX_USDC: u64 = 1_000_000_000_000_000;
/// The native token has 8 decimals on the L1 and 18 on the EVM.
const NATIVE_TO_WEI: u64 = 10_000_000_000;

/// `evm_contract` of a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvmContract {
    pub address: Address,
    /// `evm_extra_wei_decimals`
    pub extra_decimals: i8,
}

/// A row of `ta2`, the tokens that are aligned with a quote token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Aligned {
    /// `tea`
    pub reserve: Address,
    /// `erc`
    pub erc20: Address,
}

/// What the L1 keeps for its transfers to the EVM, and when it builds the blocks of the EVM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L1ToEvm {
    /// `evm_enabled`
    pub enabled: bool,
    /// `ul` of `hyper_evm`, which stops token 0.
    pub usdc_stopped: bool,
    /// `initial_usdc_evm_system_balance`
    pub usdc_limit: u64,
    /// `ub` of `hyper_evm`: the most that was ever left after all that is owed in token 0.
    pub highest_rest: U256,
    /// `put` of `hyper_evm`: what the EVM has sent of token 0 while it was stopped, by receiver.
    pub put: BTreeMap<Address, u64>,
    /// By token index.
    pub aligned: BTreeMap<u64, Aligned>,
    /// By token index.
    pub contracts: BTreeMap<usize, EvmContract>,
    /// `user_to_evm_to_l1_wei_remaining`, which #115 keeps on every chain but Mainnet.
    pub remaining: BTreeMap<Address, u64>,
    /// The last small block, whose successor's base fee is the gas price.
    pub last_small_block: Option<ActionFeeParent>,
    pub native: Vec<NativeTransfer>,
    pub erc20: Vec<Erc20Transfer>,
    /// HyperEvm.ft at +0x2658. A selected EE vote consumes the front.
    pub failed: VecDeque<Erc20Transfer>,
    /// `bucket_guard` of the small and of the big blocks. A period of 0 builds none.
    pub small_guard: BucketGuard,
    pub big_guard: BucketGuard,
}

impl Default for L1ToEvm {
    fn default() -> Self {
        Self {
            enabled: false,
            usdc_stopped: false,
            usdc_limit: 0,
            highest_rest: U256::ZERO,
            put: BTreeMap::new(),
            aligned: BTreeMap::new(),
            contracts: BTreeMap::new(),
            remaining: BTreeMap::new(),
            last_small_block: None,
            native: Vec::new(),
            erc20: Vec::new(),
            failed: VecDeque::new(),
            small_guard: BucketGuard::new(0),
            big_guard: BucketGuard::new(0),
        }
    }
}

type Row = (Address, ([u8; 32], (Address, Address)));
type RowData = (Vec<u8>, ([u8; 32], (u64, (u64, u32))));
type SavedTransfer = (u64, (Row, Option<RowData>));
type Saved = (
    ((bool, bool), (u64, Option<(u64, (u64, u64))>)),
    (
        (Vec<(usize, (Address, u8))>, Vec<(Address, u64)>),
        (Vec<(Address, [u8; 32])>, Vec<SavedTransfer>),
    ),
    (((u64, u64), (u64, u64)), ([u8; 32], (Vec<(Address, u64)>, Vec<(u64, (Address, Address))>))),
);

fn save_transfer(row: &Erc20Transfer) -> SavedTransfer {
    let data = row.data.clone().map(|d| (d.data, (d.recipient, (d.gas_limit, (d.nonce, d.chain)))));
    (row.token, ((row.user, (row.wei.to_be_bytes(), (row.system_address, row.contract))), data))
}

fn restore_transfer((token, ((user, (wei, (system_address, contract))), data)): SavedTransfer) -> Erc20Transfer {
    Erc20Transfer {
        wei: U256::from_be_bytes(wei),
        token,
        data: data.map(|(data, (recipient, (gas_limit, (nonce, chain))))| TransferData {
            data, recipient, gas_limit, nonce, chain,
        }),
        system_address,
        contract,
        user,
    }
}

impl L1ToEvm {
    /// RE-010-i3912-ee-transfer-queue-115. Both paths pop at most one row.
    pub(crate) fn resolve_failed_transfer(&mut self, discard: bool) {
        if let Some(mut row) = self.failed.pop_front() && !discard {
            row.data = None;
            self.erc20.push(row);
        }
    }

    // Keep old ledgers unchanged when ft is empty.
    pub(crate) fn encode_failed(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, self.failed.iter().map(save_transfer).collect::<Vec<_>>());
        out
    }

    pub(crate) fn decode_failed(&mut self, input: &mut &[u8]) -> Result<(), String> {
        self.failed = take::<Vec<SavedTransfer>>(input)?.into_iter().map(restore_transfer).collect();
        Ok(())
    }

    /// Whether the end of the L1 block at `time_ms` builds a block of this lane (`0x2c71eb0`), which
    /// asks for the small ones first. Evidence: `research/work-items/RE-011-i3918-evm-block-cadence`.
    pub fn is_due(&mut self, big: bool, time_ms: u64) -> bool {
        let guard = if big { &mut self.big_guard } else { &mut self.small_guard };
        self.enabled && guard.guard(time_ms)
    }

    /// `remaining` after `amount` of token 0 has moved, for the account that it counts for.
    /// `0x2bfdc44..0x2bfde22`.
    pub(crate) fn count(
        &self,
        mainnet: bool,
        (from, to, home): (Address, Address, Address),
        (token, amount): (usize, u64),
    ) -> Result<Option<(Address, u64)>, u16> {
        let Some(contract) = self.contracts.get(&0).filter(|_| token == 0 && !mainnet) else {
            return Ok(None);
        };
        if to == home {
            let before = self.remaining.get(&from).copied().unwrap_or(0);
            return Ok(Some((from, before.saturating_add(amount))));
        }
        if from != contract.address && (from != home || to == contract.address) {
            return Ok(None);
        }
        let left = self.remaining.get(&to).and_then(|left| left.checked_sub(amount));
        left.map(|left| Some((to, left))).ok_or(TAG_NOT_SENT_BEFORE)
    }

    pub(crate) fn encode(state: Option<&Self>) -> Vec<u8> {
        let mut out = Vec::new();
        let saved: Option<Saved> = state.map(|s| {
            let parent = s.last_small_block.map(|p| (p.gas_used, (p.gas_limit, p.base_fee_wei)));
            let contracts = s.contracts.iter().map(|(&t, c)| (t, (c.address, c.extra_decimals as u8))).collect();
            let native = s.native.iter().map(|row| (row.user, row.wei.to_be_bytes())).collect();
            let erc20 = s.erc20.iter().map(save_transfer);
            let guards = (row_of(&s.small_guard), row_of(&s.big_guard));
            let remaining = s.remaining.iter().map(|(&user, &wei)| (user, wei)).collect();
            let put = s.put.iter().map(|(&user, &amount)| (user, amount)).collect();
            let aligned = s.aligned.iter().map(|(&token, row)| (token, (row.reserve, row.erc20))).collect();
            let usdc = (s.highest_rest.to_be_bytes(), (put, aligned));
            (((s.enabled, s.usdc_stopped), (s.usdc_limit, parent)), ((contracts, remaining), (native, erc20.collect())), (guards, usdc))
        });
        put(&mut out, saved);
        out
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Option<Self>, String> {
        let saved = take::<Option<Saved>>(input)?;
        Ok(saved.map(|(((enabled, usdc_stopped), (usdc_limit, parent)), ((contracts, remaining), (native, erc20)), ((small, big), (rest, (put, aligned))))| Self {
            enabled,
            usdc_stopped,
            usdc_limit,
            highest_rest: U256::from_be_bytes(rest),
            put: put.into_iter().collect(),
            aligned: aligned.into_iter().map(|(token, (reserve, erc20))| (token, Aligned { reserve, erc20 })).collect(),
            contracts: contracts
                .into_iter()
                .map(|(token, (address, extra))| (token, EvmContract { address, extra_decimals: extra as i8 }))
                .collect(),
            remaining: remaining.into_iter().collect(),
            last_small_block: parent.map(|(gas_used, (gas_limit, base_fee_wei))| ActionFeeParent {
                gas_used,
                gas_limit,
                base_fee_wei,
            }),
            native: native.into_iter().map(|(user, wei)| NativeTransfer { user, wei: U256::from_be_bytes(wei) }).collect(),
            erc20: erc20.into_iter().map(restore_transfer).collect(),
            failed: VecDeque::new(),
            small_guard: BucketGuard { bucket_millis: small.0, last_bucket: small.1 },
            big_guard: BucketGuard { bucket_millis: big.0, last_bucket: big.1 },
        }))
    }
}

fn row_of(guard: &BucketGuard) -> (u64, u64) {
    (guard.bucket_millis, guard.last_bucket)
}

/// What a transfer reads and writes besides the balances. Without a `state` one to the EVM refuses
/// the block.
#[derive(Default)]
pub(crate) struct Route<'a> {
    pub state: Option<&'a mut L1ToEvm>,
    pub multi_sig: Option<&'a MultiSigUsers>,
    pub mainnet: bool,
    /// `0x3bf61d0` for the native token. The outer `None` is a price that hl-node does not know.
    pub native_price: Option<Option<u64>>,
}

/// A transfer to the system address of its token.
pub(crate) struct ToEvm {
    pub user: Address,
    pub unpaid: bool,
    /// Who pays for the gas in place of the sender. Only `DeployerSendToEvmForFrozenUser` names one.
    pub payer: Option<Address>,
    pub system: Address,
    pub token: usize,
    pub amount: u64,
    pub data: Option<TransferData>,
}

/// `units * 10^extra` in 256 bits, or without a remainder for a negative `extra`.
fn to_wei(units: u64, extra: i8) -> Option<U256> {
    let digits = u32::from(extra.unsigned_abs());
    if extra < 0 {
        let scale = 10u64.checked_pow(digits)?;
        return (units % scale == 0).then(|| U256::from_u64(units / scale));
    }
    let mut wei = U256::from_u64(1);
    for _ in 0..digits {
        wei = wei.checked_mul(U256::from_u64(10))?;
    }
    wei.checked_mul(U256::from_u64(units))
}

/// The path of `0x2bfd360` for the EVM. The outer error refuses the block, and the inner one is a
/// #115 tag, which leaves everything as it was. `Ok(Ok(true))` clears the sender's unpaid mark.
pub(crate) fn transfer(
    fees: spot_send::PerpFees<'_>,
    spot: &mut SpotClearinghouse,
    moves: &mut Moves,
    (native_token, quote): (Option<usize>, Option<&QuoteTokens>),
    route: &mut Route<'_>,
    request: ToEvm,
) -> Result<Result<bool, u16>, String> {
    let ToEvm { user, unpaid, payer, system, token, amount, data } = request;
    let state = route.state.as_deref_mut().ok_or("a transfer to the EVM is not implemented")?;
    if token == 0 {
        let held = spot.user_states.get(&system).and_then(|rows| rows.get(&0)).map_or(0, |row| row.total);
        if state.usdc_stopped || held.checked_add(amount).is_none_or(|after| after > state.usdc_limit) {
            return Ok(Err(TAG_USDC_LIMIT));
        }
    }
    if !spot.spot_hold_fits_total(&user, token, amount) {
        return Ok(Err(spot_send::TAG_BALANCE));
    }
    let counted = match state.count(route.mainnet, (user, system, system), (token, amount)) {
        Ok(counted) => counted,
        Err(tag) => return Ok(Err(tag)),
    };
    if !state.enabled {
        return Ok(Err(TAG_NOT_ON_EVM));
    }
    if route.multi_sig.is_some_and(|users| users.contains(&user)) {
        return Ok(Err(TAG_MULTI_SIG));
    }
    if token == 0 && amount > MAX_USDC {
        return Ok(Err(TAG_USDC_AMOUNT));
    }
    let native = native_token == Some(token);
    let paid = if native {
        if data.is_some() {
            return Ok(Err(TAG_NATIVE_WITH_DATA));
        }
        if state.native.len() >= MAX_NATIVE_ROWS {
            return Ok(Err(TAG_QUEUE_FULL));
        }
        let wei = U256::from_u64(amount).wrapping_mul(U256::from_u64(NATIVE_TO_WEI));
        state.native.push(NativeTransfer { wei, user });
        false
    } else {
        let Some(&EvmContract { address: contract, extra_decimals }) = state.contracts.get(&token) else {
            return Ok(Err(TAG_NOT_ON_EVM));
        };
        let Some(wei) = to_wei(amount, extra_decimals) else {
            return Ok(Err(TAG_NOT_WHOLE));
        };
        let Some(native) = native_token else {
            return Ok(Err(TAG_NO_NATIVE));
        };
        // Here only `0x38c2000` limits the gas. The limit of 100 HYPE comes after the prices.
        let gas_limit = data.as_ref().map(|data| data.gas_limit);
        let gas = match action_gas_charge(state.erc20.len(), state.last_small_block, gas_limit) {
            Ok(units) => units,
            Err(ActionFeeError::QueueFull) => return Ok(Err(TAG_QUEUE_FULL)),
            Err(ActionFeeError::FeeLimit) => return Ok(Err(TAG_GAS_LIMIT)),
            Err(ActionFeeError::PriceOverflow) => return Err("#115 panics: the gas price overflows".into()),
        };
        let price = || route.native_price.ok_or("the price of the native token is not known");
        let fee = usd::activation_fee(fees.house, spot, (user, unpaid), system);
        let activation = if fee == 0 {
            0
        } else {
            // A native token that is a quote token counts as one dollar.
            let price = match quote.is_some_and(|quote| quote.contains_key(&native)) {
                true => Some(spot_send::quote_price(spot, native)?),
                false => price()?,
            };
            let Some(price) = price else {
                return Ok(Err(TAG_NO_PRICE));
            };
            match spot_send::units_for(spot, native, fee * 100, price)? {
                Some(units) => units,
                None => return Ok(Err(spot_send::TAG_FEE_OVERFLOW)),
            }
        };
        let Ok(units) = limit_action_fee(gas, activation) else {
            return Ok(Err(TAG_GAS_LIMIT));
        };
        let payer = payer.unwrap_or(user);
        if spot.spot_hold_fits_total(&payer, native, units) {
            spot_send::take_fee(spot, payer, native, units)?;
            moves.push(Move::Spot { user: payer, token: native, wei: units, debit: true });
        } else {
            let Some(quote) = quote.filter(|quote| quote.get(&token) == Some(&0)) else {
                return Ok(Err(spot_send::TAG_FEE_UNPAID));
            };
            let Some(price) = price()? else {
                return Ok(Err(TAG_NO_PRICE));
            };
            let Some(usd) = spot_send::worth(spot, native, units, price)? else {
                return Ok(Err(spot_send::TAG_FEE_OVERFLOW));
            };
            // The amount leaves the balance of the sender, not of another payer.
            let sent = if payer == user { amount } else { 0 };
            match spot_send::pay_fee(fees, spot, quote, (user, payer), (token, sent), usd)? {
                Ok((token, wei)) => moves.push(Move::Spot { user: payer, token, wei, debit: true }),
                Err(tag) => return Ok(Err(tag)),
            }
        }
        let token = token as u64;
        state.erc20.push(Erc20Transfer { wei, token, data, system_address: system, contract, user });
        true
    };
    state.remaining.extend(counted);
    let price = route.native_price.flatten().filter(|_| native);
    spot_send::move_amount(spot, moves, (user, system), (token, amount), price)?;
    Ok(Ok(paid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};

    use crate::cum_ledger::Coverage;

    impl L1ToEvm {
        pub(crate) fn sample() -> Self {
            let (system_address, contract, user) = ([0x20; 20], [0x21; 20], [0x23; 20]);
            let data = TransferData { data: vec![1, 2], recipient: [3; 32], gas_limit: 4, nonce: 5, chain: 6 };
            let row = |wei, data| Erc20Transfer { wei, token: 7, data, system_address, contract, user };
            Self {
                enabled: true,
                usdc_stopped: true,
                usdc_limit: 8,
                highest_rest: U256([1, 2, 3, 4]),
                put: [([12; 20], 13)].into(),
                aligned: [(14, Aligned { reserve: [15; 20], erc20: [16; 20] })].into(),
                contracts: [(0, EvmContract { address: contract, extra_decimals: -2 })].into(),
                remaining: [(user, 9)].into(),
                last_small_block: Some(ActionFeeParent { gas_used: 10, gas_limit: 11, base_fee_wei: 12 }),
                native: vec![NativeTransfer { wei: U256::from_u64(13), user }],
                erc20: vec![row(U256::from_u128(u128::MAX), Some(data)), row(U256::from_u64(0), None)],
                failed: VecDeque::new(),
                small_guard: BucketGuard { bucket_millis: 14, last_bucket: 15 },
                big_guard: BucketGuard { bucket_millis: 16, last_bucket: 17 },
            }
        }
    }

    const STATES: &str = include_str!("../../../research/work-items/RE-011-i3918-l1-to-evm-queues/states.tsv");
    const CASES: &str = include_str!("../../../research/work-items/RE-011-i3918-l1-to-evm-queues/cases.tsv");

    type Rows = BTreeMap<usize, (u64, u64, u64)>;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    fn address(text: &str) -> Address {
        hex(text).try_into().unwrap()
    }

    /// The parts of a list, none for `-`.
    fn list(text: &str, separator: char) -> impl Iterator<Item = &str> {
        text.split(separator).filter(move |_| text != "-")
    }

    fn numbers(text: &str, separator: char) -> Vec<u64> {
        text.split(separator).map(|v| v.parse().unwrap()).collect()
    }

    fn data(text: &str) -> Option<TransferData> {
        let f: Vec<&str> = list(text, '/').collect();
        let [data, recipient, gas_limit, nonce, chain] = f[..] else { return None };
        Some(TransferData {
            data: hex(data),
            recipient: hex(recipient).try_into().unwrap(),
            gas_limit: gas_limit.parse().unwrap(),
            nonce: nonce.parse().unwrap(),
            chain: chain.parse().unwrap(),
        })
    }

    fn wei(text: &str) -> U256 {
        text.bytes().fold(U256::from_u64(0), |sum, digit| {
            sum.wrapping_mul(U256::from_u64(10)).wrapping_add(U256::from_u64((digit - b'0').into()))
        })
    }

    struct Case {
        spot: SpotClearinghouse,
        state: L1ToEvm,
        native: Option<usize>,
        quote: QuoteTokens,
        mainnet: bool,
        price: Option<u64>,
        multi_sig: MultiSigUsers,
        unpaid: Vec<Address>,
    }

    /// A row of `states.tsv`.
    fn state(f: &[&str]) -> Case {
        let tokens = [("USDC", 8, 8), ("PURR", 0, 5), ("ABC", 0, 2), ("HYPE", 2, 8), ("ZERO", 0, 0), ("BIG", 5, 18)];
        let token = |(name, sz_decimals, wei_decimals): (&str, _, _)| SpotTokenSpec { name: name.into(), sz_decimals, wei_decimals };
        let mut spot = SpotClearinghouse { tokens: tokens.map(token).into(), ..Default::default() };
        for user in list(f[1], ';') {
            let (user, rows) = user.split_once('=').unwrap();
            let user = spot.user_states.entry(address(user)).or_default();
            for row in rows.split(',').filter(|row| !row.is_empty()) {
                let [token, total, hold] = numbers(row, ':')[..] else { panic!("{row}") };
                user.insert(token as usize, SpotBalance { total, hold, entry_ntl: 0 });
            }
        }
        let contracts = list(f[4], ',').map(|row| {
            let (token, row) = row.split_once('=').unwrap();
            let (contract, extra) = row.split_once(':').unwrap();
            (token.parse().unwrap(), EvmContract { address: address(contract), extra_decimals: extra.parse().unwrap() })
        });
        let zero = U256::from_u64(0);
        let native = NativeTransfer { wei: zero, user: [0; 20] };
        let erc20 = Erc20Transfer { wei: zero, token: 0, data: None, system_address: [0; 20], contract: [0; 20], user: [0; 20] };
        // The tag of the header is 0 when it has no base fee.
        let parent = list(f[12], '/').map(|v| v.parse().unwrap()).collect::<Vec<u64>>();
        let state = L1ToEvm {
            enabled: f[8] == "1",
            usdc_stopped: f[9] != "0",
            usdc_limit: f[10].parse().unwrap(),
            contracts: contracts.collect(),
            remaining: remaining(f[15]),
            last_small_block: (parent.first() == Some(&1)).then(|| ActionFeeParent {
                base_fee_wei: parent[1],
                gas_limit: parent[2],
                gas_used: parent[3],
            }),
            native: vec![native; f[6].parse().unwrap()],
            erc20: vec![erc20; f[7].parse().unwrap()],
            ..Default::default()
        };
        let native = list(f[3], ',').next().map(|token| token.parse().unwrap());
        let price = list(f[13], ',')
            .map(|pair| numbers(pair, ':'))
            .find(|pair| native == Some(pair[0] as usize) && pair[1] == 0)
            .map(|pair| pair[2]);
        Case {
            spot,
            state,
            native,
            quote: list(f[14], ',').map(|kv| kv.split_once('=').unwrap()).map(|(t, v)| (t.parse().unwrap(), v.parse().unwrap())).collect(),
            mainnet: f[11] == "3",
            price,
            multi_sig: MultiSigUsers::of(list(f[5], ',').map(address)),
            unpaid: list(f[2], ',').map(address).collect(),
        }
    }

    fn remaining(text: &str) -> BTreeMap<Address, u64> {
        list(text, ',').map(|kv| kv.split_once('=').unwrap()).map(|(a, v)| (address(a), v.parse().unwrap())).collect()
    }

    fn rows(spot: &SpotClearinghouse, user: Address) -> Option<Rows> {
        let rows = spot.user_states.get(&user)?;
        Some(rows.iter().map(|(&token, b)| (token, (b.total, b.hold, b.entry_ntl))).collect())
    }

    /// The rows that #115 leaves: those from before with the changes of the packet.
    fn after(before: Option<Rows>, changes: &str) -> Option<Rows> {
        if changes == "absent" {
            return None;
        }
        let mut rows = before.unwrap_or_default();
        for change in list(changes, ',') {
            let (token, row) = change.split_once('=').unwrap();
            let row = numbers(row, ':');
            rows.insert(token.parse().unwrap(), (row[0], row[1], row[2]));
        }
        Some(rows)
    }

    /// Every request of the packet, run by #115 through `0x2bfd360`: the result, the queued rows, all
    /// balances, `cumLedger`, the unpaid mark, `token_fees_collected` and the remaining amounts.
    #[test]
    fn transfers_to_the_evm_follow_0x2bfd360() {
        let states: BTreeMap<&str, Vec<&str>> =
            STATES.lines().skip(1).map(|line| line.split('\t').collect::<Vec<_>>()).map(|f| (f[0], f)).collect();
        let mut counts = BTreeMap::<&str, usize>::new();
        for line in CASES.lines().skip(1) {
            let f: Vec<&str> = line.split('\t').collect();
            let Case { mut spot, mut state, native, quote, mainnet, price, multi_sig, unpaid } = state(&states[f[0]]);
            let (token, amount) = (f[1].parse().unwrap(), f[2].parse().unwrap());
            let (user, to) = (address(f[3]), address(f[4]));
            let payer = list(f[6], ',').next().map(address);
            let is_unpaid = unpaid.contains(&user);
            let who = [Some(user), Some(to), payer];
            let before = who.map(|user| user.and_then(|user| rows(&spot, user)));
            let (old_state, old_spot) = (state.clone(), spot.clone());
            let (native_rows, erc20_rows) = (state.native.len(), state.erc20.len());

            let system = if native == Some(token) { usd::NATIVE_SYSTEM } else { usd::prefixed(0x20, token as u64) };
            let mut moves = Vec::new();
            let mut route = Route { state: Some(&mut state), multi_sig: Some(&multi_sig), mainnet, native_price: Some(price) };
            let fees = spot_send::PerpFees {
                house: &mut Default::default(), vaults: &Default::default(), aggregate: &mut 0,
            };
            let got = if to == system {
                let request = ToEvm { user, unpaid: is_unpaid, payer, system, token, amount, data: data(f[5]) };
                transfer(fees, &mut spot, &mut moves, (native, Some(&quote)), &mut route, request)
            } else {
                let tokens = (native, Some(&quote), None);
                spot_send::settle(fees, &mut spot, &mut moves, tokens, (user, is_unpaid), to, token, amount, &mut route)
            };

            if let Some(tag) = f[7].strip_prefix("0x") {
                assert_eq!(got, Ok(Err(u16::from_str_radix(tag, 16).unwrap())), "{line}");
                assert!(f[9] == "-" && state == old_state && moves.is_empty(), "{line}");
                assert_eq!((&spot.user_states, &spot.token_fees_collected), (&old_spot.user_states, &old_spot.token_fees_collected), "{line}");
                *counts.entry("refused").or_default() += 1;
                continue;
            }
            assert_eq!(f[7], "ok", "{line}");
            if matches!(&got, Err(e) if e.contains("from the contract of USDC")) {
                assert!(f[11].starts_with(&format!("{token}={amount}:")), "{line}");
                *counts.entry("free account").or_default() += 1;
                continue;
            }
            let paid = got.unwrap_or_else(|e| panic!("{e}: {line}")).unwrap_or_else(|tag| panic!("{tag:#x}: {line}"));
            for ((user, before), changes) in who.into_iter().zip(before).zip([f[10], f[11], f[12]]) {
                let Some(user) = user else { continue };
                // A sender who pays has the change in both columns.
                assert_eq!(rows(&spot, user), after(before, changes), "{line}");
            }
            assert_eq!(state.remaining, remaining(f[15]), "{line}");
            let fees: BTreeMap<usize, u64> =
                list(f[14], ',').map(|kv| kv.split_once('=').unwrap()).map(|(t, v)| (t.parse().unwrap(), v.parse().unwrap())).collect();
            assert_eq!(spot.token_fees_collected.clone().into_iter().collect::<BTreeMap<_, _>>(), fees, "{line}");
            if let Some((cents, mark)) = f[13].split_once('/') {
                let (mut claims, mut coverage): (crate::block_actions::Claims, _) = (Default::default(), Coverage::genesis());
                claims.prices.valuation.extend(price.map(|price| (3, price)));
                coverage.apply(&mut claims, &spot, |_| false, moves);
                assert_eq!(coverage.cents(&claims, &payer.unwrap_or(user)), Some(cents.parse().unwrap()), "{line}");
                let left = payer.unwrap_or(user) == user && is_unpaid && !paid;
                assert_eq!(mark, if left { "1" } else { "0" }, "{line}");
            }
            let mut queued = Vec::new();
            let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
            for row in &state.native[native_rows..] {
                queued.push((format!("native::{}", hex(&row.user)), row.wei));
            }
            for row in &state.erc20[erc20_rows..] {
                let data = row.data.as_ref().map_or("-".into(), |d| {
                    format!("{}/{}/{}/{}/{}", hex(&d.data), hex(&d.recipient), d.gas_limit, d.nonce, d.chain)
                });
                let [system, contract, user] = [row.system_address, row.contract, row.user].map(|a| hex(&a));
                queued.push((format!("erc20:{}::{system}:{contract}:{user}:{data}", row.token), row.wei));
            }
            let want: Vec<_> = list(f[9], ',')
                .map(|row| {
                    let mut parts: Vec<&str> = row.split(':').collect();
                    let at = if parts[0] == "native" { 1 } else { 2 };
                    let amount = std::mem::take(&mut parts[at]);
                    (parts.join(":"), wei(amount))
                })
                .collect();
            assert_eq!(queued, want, "{line}");
            *counts.entry(if want.is_empty() { "within the L1" } else { "queued" }).or_default() += 1;
        }
        assert_eq!(counts, [("free account", 7), ("queued", 399), ("refused", 768), ("within the L1", 160)].into());
    }

    /// Selection sees the payer. The class transfer uses the original sender.
    #[test]
    fn queue_fee_keeps_the_transfer_even_if_the_other_payer_cannot_pay() {
        use exchange::orchestrator::PerpDexClearinghouse;

        let cases = include_str!("../../../research/work-items/RE-010-i11358-spot-perp-fee/queue.tsv");
        let fixture: Vec<_> = STATES.lines().find(|l| l.starts_with("hype_none_quote_poor\t")).unwrap().split('\t').collect();
        let (user, other, system) = ([0x51; 20], [0x52; 20], usd::prefixed(0x20, 0));
        let mut counts = [0; 3];
        for line in cases.lines().skip(1) {
            let f: Vec<_> = line.split('\t').collect();
            let Case { mut spot, mut state, native, quote, mainnet, price, multi_sig, .. } = state(&fixture);
            let payer = list(f[2], ',').next().map(address);
            let mut house = PerpDexClearinghouse::default();
            for (who, base) in [(user, f[0]), (other, f[1])] {
                house.funding.accounts.entry(who).or_default().cross_balance = base.parse().unwrap();
            }
            let mut net = 9_000_000;
            let fees = spot_send::PerpFees { house: &mut house, vaults: &Default::default(), aggregate: &mut net };
            let mut route = Route { state: Some(&mut state), multi_sig: Some(&multi_sig), mainnet, native_price: Some(price) };
            let request = ToEvm { user, unpaid: false, payer, system, token: 0, amount: 400_000_000, data: None };
            let before = spot.clone();
            let mut moves = Vec::new();
            let got = transfer(fees, &mut spot, &mut moves, (native, Some(&quote)), &mut route, request);
            let (index, want) = match f[3] {
                "ok" => (0, Ok(true)),
                "0x105" => (1, Err(0x105)),
                "0x34" => (2, Err(0x34)),
                _ => panic!("{line}"),
            };
            counts[index] += 1;
            assert_eq!(got, Ok(want), "{line}");
            for (who, balance) in [(user, f[4]), (other, f[5])] {
                assert_eq!(house.funding.accounts[&who].cross_balance.to_string(), balance, "{line}");
            }
            assert_eq!(net.to_string(), f[6], "{line}");
            for (who, changes) in [(Some(user), f[7]), (Some(system), f[8]), (payer, f[9])] {
                if let Some(who) = who {
                    assert_eq!(rows(&spot, who), after(rows(&before, who), changes), "{line}");
                }
            }
            let collected = spot.token_fees_collected.iter().map(|(t, v)| format!("{t}={v}")).collect::<Vec<_>>();
            assert_eq!(collected, list(f[10], ',').collect::<Vec<_>>(), "{line}");
            assert_eq!(state.remaining, remaining(f[11]), "{line}");
            assert!(state.native.is_empty(), "{line}");
            if f[12] == "-" {
                assert!(state.erc20.is_empty() && moves.is_empty(), "{line}");
            } else {
                let row: Vec<_> = f[12].split(':').collect();
                let expected = Erc20Transfer {
                    token: row[1].parse().unwrap(), wei: wei(row[2]), system_address: address(row[3]),
                    contract: address(row[4]), user: address(row[5]), data: None,
                };
                assert_eq!(state.erc20, [expected], "{line}");
            }
        }
        assert_eq!(counts, [6, 5, 1]);
    }


    /// Every row of the packet: `0x2c71eb0` run from its entry until it leaves the EVM.
    #[test]
    fn evm_blocks_are_due_as_in_0x2c71eb0() {
        let cases = include_str!("../../../research/work-items/RE-011-i3918-evm-block-cadence/cases.tsv");
        let (mut built, mut skipped) = ([0; 2], 0);
        for line in cases.lines().skip(1) {
            let f: Vec<&str> = line.split('\t').collect();
            if f[6] == "0" && f[5] == "1" {
                // Without a genesis block of the EVM #115 panics.
                assert_eq!(f[7], "panic");
                skipped += 1;
                continue;
            }
            // The target counts a time before 1970 as 0.
            let time_ms = f[0].parse::<i64>().unwrap().max(0) as u64;
            let guard = |at: usize| BucketGuard {
                bucket_millis: f[at].parse().unwrap(),
                last_bucket: f[at + 1].parse().unwrap(),
            };
            let mut state = L1ToEvm { enabled: f[5] == "1", small_guard: guard(1), big_guard: guard(3), ..Default::default() };
            let mut lanes = Vec::new();
            for big in [false, true] {
                if state.is_due(big, time_ms) {
                    built[usize::from(big)] += 1;
                    lanes.push(format!("{}/{}/{}", u8::from(big), state.small_guard.last_bucket, state.big_guard.last_bucket));
                }
            }
            assert_eq!(lanes.join(","), if f[8] == "-" { "" } else { f[8] }, "{line}");
            assert_eq!([state.small_guard, state.big_guard].map(|g| g.last_bucket.to_string()), [f[9], f[10]], "{line}");
        }
        assert_eq!((built, skipped), ([287, 222], 1));
    }
}

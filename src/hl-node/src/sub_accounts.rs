//! Sub-accounts: `createSubAccount`, `subAccountModify` and `subAccountTransfer`.
//!
//! The handlers (`0x285c7e0`, `0x366b0d0`, `0x2c007e0`) are those of the
//! reconstructed #115 dispatcher. This module lends them the state of the
//! accounts, takes the result back and stores the rows of each owner. Evidence:
//! `research/work-items/RE-010-i11358-sub-accounts`.
//!
//! An action that its signer makes for a sub-account is refused before it gets
//! here. So a sub-account holds balances, and nothing trades for it.

use std::collections::{BTreeMap, BTreeSet};

use action_wire::Address;
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use exchange::action_dispatch::accounts::AccountState;
use exchange::action_dispatch::checks::{DexState, SpotState, TradingState};
use exchange::action_dispatch::selection::{
    ActionView, DispatchError, HandlerContext, HandlerResult, SelectorState,
};
use exchange::action_dispatch::set_referrer::Moment;
use exchange::action_dispatch::sub_accounts::{self as tracker, derive_address};
use vaults::sub_account::ExistingSubAccount;

use crate::block_actions::ReplayLedger;
use crate::cum_ledger::{Move, Moves};
use crate::ledgers::{Ledgers, put, take};
use crate::trades::{Venue, main_dex};
use crate::usd;

/// The tag words of router arms 6, 31 and 32.
const CREATE: u64 = 0x86 + 6;
const MODIFY: u64 = 0x86 + 31;
const TRANSFER: u64 = 0x86 + 32;
/// In place of the first word of a text that is absent.
const NO_TEXT: u64 = 1 << 63;

const TAG_DUPLICATE: u16 = 0xe7;
const TAG_NOT_OWNED: u16 = 0xe9;
const TAG_VOLUME: u16 = 0xec;
const TAG_AMOUNT: u16 = 0x154;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubAccount {
    pub address: Address,
    pub name: String,
    /// The clock of the block that created it, in milliseconds.
    pub created_ms: u64,
}

/// The rows of each owner, in the order of their creation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubAccounts(pub(crate) BTreeMap<Address, Vec<SubAccount>>);

/// What the actions change. An error of one is a #115 tag.
#[derive(Debug, PartialEq)]
pub(crate) enum Request {
    Create { name: String },
    /// `None` leaves the name, and only looks for the account.
    Modify { account: Address, name: Option<String> },
    Transfer { account: Address, is_deposit: bool, usd: u64 },
}

type Row = (Address, (String, u64));

impl SubAccounts {
    /// The rows at +0x3c58 of `owner`.
    pub fn of(&self, owner: &Address) -> &[SubAccount] {
        self.0.get(owner).map_or(&[], Vec::as_slice)
    }

    /// The rows of `owner`, or `None` if it never created one. An owner is
    /// stored with its first row, so `Some` is never empty here.
    pub fn rows(&self, owner: &Address) -> Option<&[SubAccount]> {
        self.0.get(owner).map(Vec::as_slice)
    }

    pub(crate) fn addresses_of(&self, owner: &Address) -> Vec<Address> {
        self.of(owner).iter().map(|row| row.address).collect()
    }

    /// The owner that the index at +0x3ca0 gives (`0x366af60`).
    pub(crate) fn owner(&self, address: &Address) -> Option<Address> {
        self.0.iter().find(|(_, rows)| rows.iter().any(|row| row.address == *address)).map(|(owner, _)| *owner)
    }

    /// The keys of the index at +0x3ca0.
    pub(crate) fn addresses(&self) -> BTreeSet<Address> {
        self.0.values().flatten().map(|row| row.address).collect()
    }

    /// The rows of the owners among `who`, and of the owners of `who`.
    pub(crate) fn lend(&self, who: &[Address]) -> tracker::SubAccounts {
        let mut out = tracker::SubAccounts::default();
        for (owner, rows) in &self.0 {
            if who.contains(owner) || rows.iter().any(|row| who.contains(&row.address)) {
                for row in rows {
                    let entry = ExistingSubAccount { address: row.address, label: row.name.clone() };
                    out.restore(*owner, entry, moment(row.created_ms).expect("the time of an earlier block"));
                }
            }
        }
        out
    }

    /// Run an action of `user`. The outer error refuses the block. The answer is
    /// the address of a new sub-account.
    pub(crate) fn run(
        &mut self,
        venue: &mut Venue,
        spot: &mut SpotClearinghouse,
        replay: &mut ReplayLedger,
        moves: &mut Moves,
        user: Address,
        now_ms: u64,
        request: &Request,
    ) -> Result<Result<Option<Address>, u16>, String> {
        let now = moment(now_ms).ok_or("block time out of range")?;
        let mut bytes = [0; 0x40];
        let mut text = None;
        // Each handler reads this account, and knows those that exist.
        let account = match request {
            Request::Create { name } => {
                bytes[..8].copy_from_slice(&CREATE.to_le_bytes());
                text = Some(name);
                derive_address(user, self.of(&user).len() as u64, now)
            }
            Request::Modify { account, name } => {
                bytes[..8].copy_from_slice(&MODIFY.to_le_bytes());
                if name.is_none() {
                    bytes[8..16].copy_from_slice(&NO_TEXT.to_le_bytes());
                }
                bytes[0x20..0x34].copy_from_slice(account);
                text = name.as_ref();
                *account
            }
            Request::Transfer { account, is_deposit, usd } => {
                bytes[..8].copy_from_slice(&TRANSFER.to_le_bytes());
                bytes[8..16].copy_from_slice(&usd.to_le_bytes());
                bytes[0x10..0x24].copy_from_slice(account);
                bytes[0x24] = (*is_deposit).into();
                *account
            }
        };
        if let Some(text) = text {
            bytes[0x18..0x20].copy_from_slice(&(text.len() as u64).to_le_bytes());
        }
        let strings = text.map(|text| (8, text.as_bytes()));
        let action = ActionView { strings: strings.as_slice(), ..ActionView::inline(&bytes) };

        let house = main_dex(&mut venue.ex)?;
        // 0x285c8ae checks the derived address in Locus ust before volume.
        // Keep the balance checks for ledgers that predate replay row tracking.
        let exists = replay.has_ust_row(&account)
            || house.funding.accounts.contains_key(&account)
            || spot.user_states.contains_key(&account);
        let state = TradingState {
            users: [user].into_iter().chain(exists.then_some(account)).map(|who| (who, None)).collect(),
            dexes: vec![DexState::default()],
            spot: SpotState { frozen: vec![None], ..Default::default() },
            ..Default::default()
        };
        let mut accounts = AccountState {
            weight_ledger: Some(usd::perp_side(house, &[user, account])?),
            sub_accounts: self.lend(&[user, account]),
            ..Default::default()
        };
        accounts.rewards.spot = std::mem::take(spot);
        let rates = venue.live.fees();
        accounts.sub_accounts.default_rates = rates.default_rates;
        accounts.sub_accounts.settings = std::mem::take(&mut rates.settings);
        let mut context = HandlerContext {
            // Accounts have no class here.
            transfer_classes: [(user, 0), (account, 0)].into(),
            now: Some(now),
            ..Default::default()
        };
        context.cancel_volumes = std::mem::take(&mut venue.ex.open_orders.volumes);

        let selector = SelectorState::default();
        let result = usd::handled(&mut accounts, state, action, user, &selector, &context, |gate, result| match result {
            HandlerResult::SubAccountCreated(address) => {
                // 0x285d0bd inserts the child without charging it for the owner's action.
                replay.ensure_ust_row(address);
                Ok(Some(address))
            }
            HandlerResult::Success => {
                // `0x2c00c44` and `0x2c00c54`.
                moves.extend(gate.state.user_value.iter().map(|(&who, &cents)| Move::Cents(who, cents)));
                Ok(None)
            }
            _ => Err(DispatchError::InvalidRows),
        });

        venue.ex.open_orders.volumes = context.cancel_volumes;
        *spot = accounts.rewards.spot;
        venue.live.fees().settings = accounts.sub_accounts.settings;
        usd::put_back(main_dex(&mut venue.ex)?, accounts.weight_ledger);
        if result.is_ok() && !matches!(request, Request::Transfer { .. }) {
            let rows = self.0.entry(user).or_default();
            for (at, row) in accounts.sub_accounts.children.remove(&user).into_iter().flatten().enumerate() {
                match rows.get_mut(at) {
                    Some(stored) => stored.name = row.label,
                    None => rows.push(SubAccount { address: row.address, name: row.label, created_ms: now_ms }),
                }
            }
        }
        usd::tagged(result.map_err(|error| match error {
            DispatchError::DuplicateSubAccount(_) => DispatchError::Rejected(TAG_DUPLICATE),
            DispatchError::SubAccountVolume { .. } => DispatchError::Rejected(TAG_VOLUME),
            DispatchError::InvalidSubAccountTransfer { .. } => DispatchError::Rejected(TAG_NOT_OWNED),
            DispatchError::Overflow(_) => DispatchError::Rejected(TAG_AMOUNT),
            other => other,
        }))
    }

    /// One zero byte if there is nothing to store.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let row = |row: &SubAccount| (row.address, (row.name.clone(), row.created_ms));
        let rows = self.0.iter().map(|(owner, rows)| (*owner, rows.iter().map(row).collect()));
        let mut out = Vec::new();
        put(&mut out, rows.collect::<Vec<(Address, Vec<Row>)>>());
        out
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let mut out = Self::default();
        let mut seen = BTreeSet::new();
        for (owner, rows) in take::<Vec<(Address, Vec<Row>)>>(input)? {
            if rows.is_empty() {
                return Err("an owner without sub-accounts".into());
            }
            let row = |(address, (name, created_ms))| {
                moment(created_ms).ok_or("the time of a sub-account is out of range")?;
                seen.insert(address).then_some(SubAccount { address, name, created_ms }).ok_or("a repeated sub-account")
            };
            out.0.insert(owner, rows.into_iter().map(row).collect::<Result<_, _>>()?);
        }
        Ok(out)
    }
}

/// One row of the `subAccounts` reply. The #115 row writer `0x2f135d0` writes the
/// name, the two addresses, then the sub-account's clearinghouseState through the
/// writer of that reply (`0x2ec96e0` -> `0x2f13fb0`) and its spot state through the
/// writer of the spotClearinghouseState reply (`0x2f16000` -> `0x2ebd2c0` -> `0x2f0eb30`).
/// Evidence: `research/work-items/RE-012-i11361-sub-accounts`.
pub fn info_row_json(name: &str, account: &Address, master: &Address, clearinghouse_state: &str, spot_state: &str) -> String {
    let name = serde_json::to_string(name).expect("a string serializes to memory");
    format!(
        r#"{{"name":{name},"subAccountUser":"{}","master":"{}","clearinghouseState":{clearinghouse_state},"spotState":{spot_state}}}"#,
        crate::engine::format_hex_20(account),
        crate::engine::format_hex_20(master),
    )
}

/// The `subAccounts` reply of `owner`, as the #115 reader `0x297acc0` makes it. It
/// selects the DEX before it looks at the rows (`0x297ad3a`), so an unknown DEX is an
/// error also for an owner without rows. An owner without rows is `null`. Each row is
/// asked for the replies that `clearinghouseState` (same call to `0x2b91f90` as
/// `0x297bbf5`) and `spotClearinghouseState` (`0x296a390`, mode 1) give for it.
pub(crate) fn info_json(
    rows: Option<&[SubAccount]>,
    owner: &Address,
    dex: &str,
    mut replies: impl FnMut(&Address) -> Result<(String, String), String>,
) -> Result<String, String> {
    // The first DEX has no name. No other one exists here.
    if !dex.is_empty() {
        return Err("unknown dex".into());
    }
    let Some(rows) = rows else { return Ok("null".into()) };
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let (clearinghouse_state, spot_state) = replies(&row.address)?;
        out.push(info_row_json(&row.name, &row.address, owner, &clearinghouse_state, &spot_state));
    }
    Ok(format!("[{}]", out.join(",")))
}

/// `info_json` on the stored state, with the replies of `clearinghouse_state` and
/// `spot_state`. Mode 1 of `0x296a390` skips the portfolio-margin path (`0x296a535`),
/// which no account here has a class for.
pub(crate) fn info_reply(ledgers: &Ledgers, owner: &Address, dex: &str, time_ms: u64) -> Result<String, String> {
    info_json(ledgers.sub_accounts.rows(owner), owner, dex, |account| {
        let perp = crate::clearinghouse_state::json(&ledgers.perps, account, dex, time_ms)?;
        let spot = crate::spot_state::json(&ledgers.spot.tokens, ledgers.spot.user_balances(account))?;
        Ok((perp, spot))
    })
}

/// `info_reply` on a created DEX, which has no accounts: every sub-account has the empty clearinghouseState.
pub(crate) fn info_reply_on_empty_dex(ledgers: &Ledgers, owner: &Address, time_ms: u64) -> Result<String, String> {
    info_json(ledgers.sub_accounts.rows(owner), owner, "", |account| {
        let spot = crate::spot_state::json(&ledgers.spot.tokens, ledgers.spot.user_balances(account))?;
        Ok((crate::clearinghouse_state::empty_json(time_ms)?, spot))
    })
}

/// The names of the abstraction byte at row +0x108 of a `subAccounts2` row, by value
/// (jump table 0x641f40 of `0x2ede720`). The row writer `0x2f13750` omits the field for 0.
pub const ABSTRACTIONS: [&str; 5] = ["default", "disabled", "dexAbstraction", "portfolioMargin", "unifiedAccount"];

/// The abstraction byte that the #115 row constructor `0x2cfa800` stores
/// (`0x2cfb21c`..`0x2cfb2d3`) from the account class (byte +0x3c of `0x2a8a600`) and the
/// exchange bytes +0x7b8 and +0x7b9. Class 4 is portfolioMargin, or disabled when
/// +0x7b8 is 1. Another class is disabled when +0x7b9 is set, else the byte of
/// 0x04020100 at the class: 0, 1, 2 and 3 give 0, 1, 2 and 4.
pub fn abstraction(class: u8, exchange_7b8: u8, exchange_7b9: u8) -> u8 {
    if class == 4 {
        return if exchange_7b8 == 1 { 1 } else { 3 };
    }
    if exchange_7b9 != 0 {
        return 1;
    }
    (0x0402_0100u32 >> ((u32::from(class) * 8) & 31)) as u8
}

/// One row of the `subAccounts2` reply. The #115 row writer `0x2f13750` writes the name,
/// the two addresses, then `dexToClearinghouseState` as `[dex, clearinghouseState]` pairs
/// (`0x2ec1920` -> `0x2eaefc0`, each value through `0x2f13fb0` as arm 8), the spot state
/// as `subAccounts` does, and `abstraction` unless its byte is 0.
/// Evidence: `research/work-items/RE-012-i11361-sub-accounts2`.
pub fn info2_row_json(
    name: &str,
    account: &Address,
    master: &Address,
    dexes: &[(&str, &str)],
    spot_state: &str,
    abstraction: u8,
) -> String {
    let text = |text: &str| serde_json::to_string(text).expect("a string serializes to memory");
    let pairs: Vec<_> = dexes.iter().map(|(dex, state)| format!("[{},{state}]", text(dex))).collect();
    let mut out = format!(
        r#"{{"name":{},"subAccountUser":"{}","master":"{}","dexToClearinghouseState":[{}],"spotState":{spot_state}"#,
        text(name),
        crate::engine::format_hex_20(account),
        crate::engine::format_hex_20(master),
        pairs.join(","),
    );
    if abstraction != 0 {
        let name = ABSTRACTIONS.get(usize::from(abstraction)).expect("an abstraction byte of the constructor");
        out.push_str(&format!(r#","abstraction":"{name}""#));
    }
    out.push('}');
    out
}

/// What `subAccounts2` gives for one sub-account: the clearinghouseState of each DEX it
/// uses, by name, the spot state and the abstraction byte.
pub(crate) struct Row2 {
    pub dexes: Vec<(String, String)>,
    pub spot_state: String,
    pub abstraction: u8,
}

/// The `subAccounts2` reply of `owner`, as the #115 reader `0x2a35de0` makes it. It has no
/// DEX to select, so an owner without rows is `null` and nothing is refused. The
/// constructor `0x2cfa800` visits every DEX and keeps it when the sub-account's record
/// there has a nonzero cross balance (+0x48) or nonzero-position count (+0x20).
pub(crate) fn info2_json(
    rows: Option<&[SubAccount]>,
    owner: &Address,
    mut replies: impl FnMut(&Address) -> Result<Row2, String>,
) -> Result<String, String> {
    let Some(rows) = rows else { return Ok("null".into()) };
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let Row2 { dexes, spot_state, abstraction } = replies(&row.address)?;
        let dexes: Vec<_> = dexes.iter().map(|(dex, state)| (dex.as_str(), state.as_str())).collect();
        out.push(info2_row_json(&row.name, &row.address, owner, &dexes, &spot_state, abstraction));
    }
    Ok(format!("[{}]", out.join(",")))
}

/// Whether the first DEX is used, from the cross balance and the
/// `(size, isolated_balance)` of each stored position. A position row with
/// size 0 but a nonzero isolated balance is still a stored position (the
/// store keeps every non-default row, and the vault-equity reader treats
/// `size != 0 || isolated_balance != 0` as a position), so it counts
/// toward the nonzero-position count `info2_json` documents.
fn dex_used(cash: i64, positions: impl Iterator<Item = (i64, i64)>) -> bool {
    cash != 0 || positions.into_iter().any(|(size, isolated)| size != 0 || isolated != 0)
}

/// `info2_json` on the stored state. Only the first DEX (no name) exists here; it is kept
/// when the cross balance or a position is nonzero. Mode 0 of `0x296a390` would take
/// the portfolio-margin path for class 3 and up, which no account here has. Accounts
/// have class 0, and the engine has no state for exchange +0x7b9, taken as clear, so
/// the abstraction is 0 and omitted.
pub(crate) fn info2_reply(ledgers: &Ledgers, owner: &Address, time_ms: u64) -> Result<String, String> {
    info2_json(ledgers.sub_accounts.rows(owner), owner, |account| {
        let cash = ledgers.perps.balances.get(account).copied().unwrap_or(0);
        let held = ledgers.perps.trading.iter().flat_map(|trading| trading.positions_of(account));
        let dexes = if dex_used(cash, held.map(|(_, held)| (held.size, held.isolated_balance))) {
            vec![(String::new(), crate::clearinghouse_state::json(&ledgers.perps, account, "", time_ms)?)]
        } else {
            Vec::new()
        };
        let spot_state = crate::spot_state::json(&ledgers.spot.tokens, ledgers.spot.user_balances(account))?;
        Ok(Row2 { dexes, spot_state, abstraction: abstraction(0, 0, 0) })
    })
}

pub(crate) fn moment(ms: u64) -> Option<Moment> {
    let days = i32::try_from(ms / 86_400_000 + 719_163).ok()?;
    Moment::new(days, (ms / 1000 % 86_400) as u32, (ms % 1000 * 1_000_000) as u32)
}

#[cfg(test)]
pub(crate) fn next_address(owner: Address, count: u64, now_ms: u64) -> Address {
    derive_address(owner, count, moment(now_ms).unwrap())
}

#[cfg(test)]
impl SubAccounts {
    pub(crate) fn sample() -> Self {
        let row = |byte, name: &str| SubAccount { address: [byte; 20], name: name.into(), created_ms: 150 };
        // Not in the order of their addresses.
        Self([([148; 20], vec![row(151, "b"), row(149, "a")]), ([152; 20], vec![row(153, "a")])].into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::perp_ledger::PerpLedger;
    use exchange::action_dispatch::schedule_cancel::Volume;
    use node115_orderbook::Books;

    const VECTORS: &str = include_str!("../../../research/work-items/RE-010-i11358-sub-accounts/vectors.tsv");
    const OWNER: Address = [0xa0; 20];
    const OTHER: Address = [0xb0; 20];
    const CHILD: Address = [0xc0; 20];
    const NOW: u64 = 1_735_689_600_000;
    /// The result of a handler that did not refuse.
    const DONE: u16 = 0x1a2;

    fn rows(kind: &str) -> impl Iterator<Item = Vec<&'static str>> {
        VECTORS.lines().map(|row| row.split('\t').collect::<Vec<_>>()).filter(move |row| row[0] == kind)
    }

    fn named(address: Address, name: String) -> SubAccount {
        SubAccount { address, name, created_ms: 0 }
    }

    fn run(
        perps: &mut PerpLedger,
        subs: &mut SubAccounts,
        volume: u64,
        request: &Request,
    ) -> Result<Option<Address>, u16> {
        let ran = perps.with_exchange(&mut Books::new(), |venue, _, _| {
            venue.ex.open_orders.volumes.perpetual = vec![[(OWNER, Volume { scaled: volume, raw: 0 })].into()];
            let result = subs.run(
                venue,
                &mut SpotClearinghouse::default(),
                &mut ReplayLedger::default(),
                &mut Vec::new(),
                OWNER,
                NOW,
                request,
            );
            assert_eq!(venue.ex.open_orders.volumes.aggregate(OWNER).scaled, volume);
            result
        });
        ran.unwrap()
    }

    #[test]
    fn the_interpreted_target_refuses_the_same_creations() {
        let mut seen = 0;
        for row in rows("create") {
            let number = |at: usize| row[at].parse::<u64>().unwrap();
            let (volume, count, length) = (number(1), number(2), number(4) as usize);
            let mut subs = SubAccounts::default();
            let earlier: Vec<_> = (0..count).map(|n| named([n as u8; 20], format!("earlier {n}"))).collect();
            if count != 0 {
                subs.0.insert(OWNER, earlier);
            }
            let address = derive_address(OWNER, count, moment(NOW).unwrap());
            if number(3) == 1 {
                subs.0.insert(OTHER, vec![named(address, "x".into())]);
            }
            let before = subs.clone();
            let request = Request::Create { name: "a".repeat(length) };
            let result = run(&mut PerpLedger::default(), &mut subs, volume, &request);
            let expected = match u16::from_str_radix(row[5], 16).unwrap() {
                // The check of the name comes next, and allows 16 bytes.
                DONE if length > 16 => Err(0xe8),
                DONE => Ok(Some(address)),
                tag => Err(tag),
            };
            assert_eq!(result, expected, "{row:?}");
            assert_eq!(subs == before, expected.is_err());
            seen += 1;
        }
        assert_eq!(seen, 15);
    }

    #[test]
    fn the_interpreted_target_refuses_the_same_transfers() {
        let mut seen = 0;
        for row in rows("transfer") {
            let number = |at: usize| row[at].parse::<u64>().unwrap();
            let (usd, is_deposit) = (number(1), number(2) == 1);
            let mut subs = SubAccounts::default();
            match row[3] {
                "owner" => drop(subs.0.insert(OWNER, vec![named(CHILD, "a".into())])),
                "other" => drop(subs.0.insert(OTHER, vec![named(CHILD, "a".into())])),
                _ => {}
            }
            let (from, to) = if is_deposit { (OWNER, CHILD) } else { (CHILD, OWNER) };
            let held = i64::try_from(number(4)).unwrap_or(i64::MAX);
            let mut perps = PerpLedger::default();
            perps.balances.insert(from, held);
            let result = run(&mut perps, &mut subs, 0, &Request::Transfer { account: CHILD, is_deposit, usd });
            let tag = u16::from_str_radix(row[5], 16).unwrap();
            assert_eq!(result, if tag == DONE { Ok(None) } else { Err(tag) }, "{row:?}");
            let after = if tag == DONE { [held - usd as i64, usd as i64] } else { [held, 0] };
            let balance = |user| perps.balances.get(&user).copied().unwrap_or(0);
            assert_eq!([balance(from), balance(to)], after);
            seen += 1;
        }
        assert_eq!(seen, 14);
    }

    #[test]
    fn the_abstraction_byte_follows_the_class_and_the_exchange_flags() {
        // 0x2cfb21c..0x2cfb24b for classes 0 to 4 and each flag value.
        let table: Vec<_> = (0..=4).map(|class| abstraction(class, 0, 0)).collect();
        assert_eq!(table, [0, 1, 2, 4, 3]);
        assert_eq!([abstraction(4, 1, 0), abstraction(4, 2, 1), abstraction(4, 0, 1)], [1, 3, 3]);
        assert_eq!((0..=3).map(|class| abstraction(class, 1, 1)).collect::<Vec<_>>(), [1; 4]);
        assert_eq!(ABSTRACTIONS[usize::from(abstraction(3, 0, 0))], "unifiedAccount");
    }

    #[test]
    fn a_stored_owner_has_sub_accounts_of_its_own() {
        let decode = |subs: &SubAccounts| SubAccounts::decode(&mut &subs.encode()[..]);
        let sample = SubAccounts::sample();
        assert_eq!(decode(&sample), Ok(sample.clone()));
        let mut twice = sample.clone();
        let row = twice.0[&[148; 20]][0].clone();
        twice.0.get_mut(&[152; 20]).unwrap().push(row);
        assert!(decode(&twice).is_err());
        let mut empty = sample;
        empty.0.insert([1; 20], vec![]);
        assert!(decode(&empty).is_err());
        assert_eq!(SubAccounts::default().encode(), [0]);
    }

    #[test]
    fn an_isolated_balance_without_size_still_uses_the_dex() {
        // $50 of isolated balance, no cross cash and no open size.
        assert!(dex_used(0, [(0, 50_000_000)].into_iter()));
        assert!(dex_used(0, [(3, 0)].into_iter()));
        assert!(dex_used(1, [].into_iter()));
        assert!(!dex_used(0, [(0, 0)].into_iter()));
        assert!(!dex_used(0, [].into_iter()));
    }
}

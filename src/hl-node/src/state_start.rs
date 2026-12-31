//! Start the engine from a complete #115 `abci_state` file (`.rmp`, the spelling
//! of the #115 writer), and write the fields that blocks changed back into one.
//!
//! The engine has a home for some of the 58 Exchange and 16 Locus fields only.
//! [`uses`] says for each what happens with it. Blocks after such a start may
//! hold only the actions that read and write nothing else: `noop`,
//! `evmUserModify`, `setDisplayName`, `approveAgent` without a name,
//! `convertToMultiSigUser`, `cancel` and `cancelByCloid`. Any other action or
//! opaque bytes refuse the block, because going on would give a wrong state. So
//! does the cancel of an order that [`orders`] does not cover.
//!
//! Of the periodic work at the begin of a block, only that on the agents, the
//! scheduled cancels and the end of the post-only period is done. So a file
//! written by [`write_state`] is the state of #115 after the same blocks only in
//! the fields that [`uses`] calls advanced. The named path keeps the nanoseconds
//! of non-leap block timestamps.
//!
//! Evidence: `research/work-items/RE-012-i11358-state-file-start`,
//! `RE-012-i11358-state-file-cancels` and `RE-012-i11358-state-file-clocks`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::num::NonZeroI32;
use std::path::{Path, PathBuf};

use action_dispatch::checks::{APPROVAL_REQUIRED, INCOMPATIBLE_USER, is_special_address};
use action_wire::Address;
use action_wire::nonce_set::NonceRing;
use action_wire::replay::{BlockClock, ExpiryUsage};
use chrono::{DateTime, Datelike, NaiveDate, NaiveTime, Timelike};
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use exchange::action_dispatch::schedule_cancel::{Entry, Moment};
use exchange::action_dispatch::vault::Vault;
use global_constants::ChainName;
use node115_abci::abci_hash::blake3_hash;
use node115_abci::state::named_checkpoint_typed::context::Timestamp;
use node115_abci::state::named_checkpoint_typed::clearing::MainOrHip3;
use node115_abci::state::named_checkpoint_typed::exchange::{
    ExtraAgent, MainAgent, PendingRemovals, SeqMap,
};
use node115_abci::state::named_checkpoint_typed::{NamedCheckpoint, decode_named_checkpoint};
use node115_abci::state::state_file::{EXCHANGE_FIELDS, LOCUS_FIELDS};
use node115_abci::state::state_guards::EXCHANGE_BUCKET_GUARDS;
use node115_abci::state::state_maps::{EvmUserState, ScheduledCancel};
use node115_abci::state::state_records::User;
use node115_abci::state::state_scalars::{EXCHANGE_SCALARS, Scalar};
use node115_abci::state::state_times::parse_time;
use node115_abci::state::state_trackers::MultiSigSigners;
use node115_abci::state::state_ust::{Abstraction, Flag, Ln, Signed, UstRow};
pub(crate) use node115_abci::state::state_ust::Side;
use node115_nonce_key_decode::sequence::pending::Words;
use node115_nonce_key_decode::sequence::pending::main_agent;

use crate::cum_ledger::Coverage;
use crate::engine::{EngineError, NodeEngine, format_hex_32};
use crate::hardfork::{GENESIS_HARDFORK_VERSION, HardforkStart};
use crate::ledgers::{Ledgers, put, take};
use crate::multi_sig_users::{MultiSigUsers, Signers};
use crate::sub_accounts::SubAccount;

pub(crate) mod orders;
use orders::Orders;

/// The state file that a data directory started from. The state root covers its digest.
pub const START_FILE: &str = "start_state.rmp";

/// What becomes of a field of the state file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    /// Blocks read and change it, and [`write_state`] writes it.
    Advanced,
    /// Blocks read it. No action allowed after such a start changes it in #115.
    Read,
    /// Decoded and written back as it was. Blocks of #115 may change it.
    Kept,
}

/// All fields, those of Exchange first. Field 0 is the Locus itself.
pub fn uses() -> impl Iterator<Item = (&'static str, &'static str, Use)> {
    let exchange = |(index, field): (usize, &'static str)| {
        let what = match index {
            1 | 2 | 3 | 15 | 16 | 17 | 19 | 21 | 33 | 34 | 35 => Use::Advanced,
            // Of `c_staking`, the broadcasters and the signers.
            6 | 10 | 13 | 38 => Use::Read,
            _ => Use::Kept,
        };
        ("exchange", field, what)
    };
    let locus = |(index, field): (usize, &'static str)| {
        let what = match index {
            0 | 1 | 2 | 4 | 7 | 10 => Use::Advanced,
            5 | 9 | 12 => Use::Read,
            _ => Use::Kept,
        };
        ("locus", field, what)
    };
    EXCHANGE_FIELDS.into_iter().enumerate().skip(1).map(exchange).chain(LOCUS_FIELDS.into_iter().enumerate().map(locus))
}

/// What the ledgers remember of a start from a file. A section of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Started {
    /// BLAKE3 of [`START_FILE`].
    pub digest: [u8; 32],
    /// Exchange `+0x42ad`. `evmUserModify` gives `0x92` without it (`0x2c1d590`).
    pub evm_enabled: bool,
    /// Accounts that made the choice since. #115 gives each a row, also for `false`.
    pub evm_users: BTreeSet<Address>,
    /// Time of the block before the last one, in milliseconds.
    pub previous_ms: u64,
    // INFERRED #115 RE-012-peer-ingress. Sub-millisecond remainders of
    // the previous and current clocks copied at 0x54838b2..0x54838d3.
    pub previous_ns: u32,
    pub current_ns: u32,
    pub orders: Orders,
    /// An account without a row in `ust` is let in only if a broadcaster sent the bundle,
    /// or if it is itself the signer of a validator.
    pub broadcasters: BTreeSet<Address>,
    pub signers: BTreeSet<Address>,
    /// Keys and accounts that got their first row since, in that order.
    pub new_rings: Vec<Address>,
    pub new_usage: Vec<Address>,
    /// `None` in a directory that was started before these and the post-only period were kept.
    pub classes: Option<Classes>,
}

/// Which markets an account may use, field `s` of its row in `ust`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Classes {
    /// `true` for `v`. An account without the field has no entry.
    users: BTreeMap<Address, bool>,
    /// Spot pairs whose base token belongs to an outcome. No spot asset names them.
    closed_pairs: BTreeSet<u64>,
    /// Who may use the markets of the first DEX, if it keeps such a list.
    approved: Option<BTreeSet<Address>>,
}

impl Classes {
    pub fn is_closed(&self, pair: usize) -> bool {
        self.closed_pairs.contains(&(pair as u64))
    }

    /// `0x5551540` for markets of the first DEX. They are `v`, or `s` if the DEX has a list of
    /// approved accounts. The first use sets the field, and then the account keeps to it.
    pub fn admit(&mut self, user: &Address) -> Result<(), u16> {
        let class = match &self.approved {
            None => true,
            Some(approved) if approved.contains(user) => false,
            Some(_) => return Err(APPROVAL_REQUIRED),
        };
        if *user == [0; 20] || is_special_address(user) || *self.users.entry(*user).or_insert(class) == class {
            return Ok(());
        }
        Err(INCOMPATIBLE_USER)
    }
}

type ClassRow = (Vec<(Address, bool)>, (Vec<u64>, Option<Vec<Address>>));

type Row = ([u8; 32], (bool, (Vec<Address>, u64)));

impl Started {
    /// One zero byte for `None`.
    pub fn encode(started: Option<&Self>) -> Vec<u8> {
        let row = |s: &Self| (s.digest, (s.evm_enabled, (s.evm_users.iter().copied().collect(), s.previous_ms)));
        let mut out = Vec::new();
        // INFERRED local format only. Keep both original Option tags and
        // their exact bytes for every ledger with millisecond clocks.
        match started {
            Some(s) if (s.previous_ns, s.current_ns) != (0, 0) => {
                out.push(2);
                put(&mut out, (row(s), s.previous_ns, s.current_ns));
            }
            _ => put(&mut out, started.map(row) as Option<Row>),
        }
        if let Some(started) = started {
            started.orders.encode(&mut out);
            let list = |set: &BTreeSet<Address>| set.iter().copied().collect::<Vec<_>>();
            put(&mut out, (list(&started.broadcasters), list(&started.signers)));
            put(&mut out, (started.new_rings.clone(), started.new_usage.clone()));
        }
        out
    }

    /// A section of its own at the end. One zero byte for `None`.
    pub fn encode_classes(started: Option<&Self>) -> Vec<u8> {
        let row = |classes: &Classes| -> ClassRow {
            let approved = classes.approved.as_ref().map(|users| users.iter().copied().collect());
            let users = classes.users.iter().map(|(&user, &v)| (user, v)).collect();
            (users, (classes.closed_pairs.iter().copied().collect(), approved))
        };
        let mut out = Vec::new();
        put(&mut out, started.and_then(|started| started.classes.as_ref()).map(row));
        out
    }

    pub fn decode_classes(started: Option<&mut Self>, input: &mut &[u8]) -> Result<(), String> {
        let Some((users, (pairs, approved))) = take::<Option<ClassRow>>(input)? else { return Ok(()) };
        let started = started.ok_or("classes of accounts without a state file")?;
        started.classes = Some(Classes {
            users: users.into_iter().collect(),
            closed_pairs: pairs.into_iter().collect(),
            approved: approved.map(|users| users.into_iter().collect()),
        });
        Ok(())
    }

    /// Cancels of an older hl-node did not keep all that they change in the state.
    pub fn classes(&self) -> Result<&Classes, String> {
        self.classes.as_ref().ok_or_else(|| {
            "this directory was started without the post-only period; start the file in a fresh directory".into()
        })
    }

    pub fn decode(input: &mut &[u8]) -> Result<Option<Self>, String> {
        let (row, previous_ns, current_ns) = if let Some(rest) = input.strip_prefix(&[2]) {
            *input = rest;
            let (row, prev, now) = take::<(Row, u32, u32)>(input)?;
            if prev >= 1_000_000 || now >= 1_000_000 || (prev, now) == (0, 0) {
                return Err("invalid sub-millisecond checkpoint time".into());
            }
            (Some(row), prev, now)
        } else {
            (take::<Option<Row>>(input)?, 0, 0)
        };
        let Some((digest, (evm_enabled, (users, previous_ms)))) = row else {
            return Ok(None);
        };
        if input.is_empty() {
            return Err("this directory was started without the open orders; start the file in a fresh directory".into());
        }
        let evm_users = users.into_iter().collect();
        let orders = Orders::decode(input)?;
        let (broadcasters, signers) = take::<(Vec<_>, Vec<_>)>(input)?;
        let (new_rings, new_usage) = take(input)?;
        Ok(Some(Self {
            digest,
            evm_enabled,
            evm_users,
            previous_ms,
            previous_ns,
            current_ns,
            orders,
            broadcasters: broadcasters.into_iter().collect(),
            signers: signers.into_iter().collect(),
            new_rings,
            new_usage,
            classes: None,
        }))
    }
}

/// The packed date has the year and the day of the year.
fn unpack((packed, seconds, nanos): (i32, u32, u32)) -> Option<DateTime<chrono::Utc>> {
    let date = NaiveDate::from_yo_opt(packed >> 13, (packed as u32 >> 4) & 0x1ff)?;
    // Also takes the leap seconds that #115 stores as nanoseconds above 10^9.
    Some(date.and_time(NaiveTime::from_num_seconds_from_midnight_opt(seconds, nanos)?).and_utc())
}

fn millis(words: (i32, u32, u32)) -> Result<u64, String> {
    let at = unpack(words).ok_or_else(|| format!("a time out of range: {words:?}"))?;
    at.timestamp_millis().try_into().map_err(|_| "a time before 1970".into())
}

macro_rules! words {
    ($time:expr) => {
        ($time.date.packed, $time.seconds_of_day, $time.nanoseconds)
    };
}

/// The checkpoint time of these words. A macro, as this crate does not depend on
/// the crate of the type.
macro_rules! date_time {
    ($words:expr) => {{
        let words: (i32, u32, u32) = $words;
        let at = unpack(words).ok_or_else(|| format!("a time out of range: {words:?}"))?;
        let time = parse_time(&at.naive_utc().format("%Y-%m-%dT%H:%M:%S%.9f").to_string())
            .map_err(|_| "a time that #115 cannot read")?;
        if words!(time) != words {
            return Err(format!("a time that changes when it is written: {words:?}"));
        }
        time
    }};
}

fn timestamp(time_ms: u64) -> Result<Timestamp, String> {
    let at = i64::try_from(time_ms).ok().and_then(DateTime::from_timestamp_millis).ok_or("a time out of range")?;
    let time = parse_time(&at.naive_utc().format("%Y-%m-%dT%H:%M:%S%.9f").to_string())
        .map_err(|_| "a time that #115 cannot read")?;
    let (packed_date, seconds, nanos) = words!(time);
    Ok(Timestamp { packed_date, seconds, nanos })
}

fn agent_words(words: (i32, u32, u32)) -> Result<Words, String> {
    Ok((NonZeroI32::new(words.0).ok_or("an agent time without a date")?, words.1, words.2))
}

fn chain(name: &str) -> Result<ChainName, String> {
    Ok(match name {
        "Local" => ChainName::Local,
        "Sandbox" => ChainName::Sandbox,
        "Testnet" => ChainName::Testnet,
        "Mainnet" => ChainName::Mainnet,
        _ => return Err(format!("chain {name}")),
    })
}

/// The rows of `old` whose keys remain, in their order, and then the new ones:
/// those of `order` first, then the others.
fn merge<T>(old: &mut SeqMap<T>, mut rows: BTreeMap<Address, T>, order: &[Address]) {
    let keys = old.0.iter().map(|(user, _)| *user).chain(order.iter().copied().map(User));
    let mut out: Vec<_> = keys.filter_map(|user| Some((user, rows.remove(&user.0)?))).collect();
    out.extend(rows.into_iter().map(|(user, row)| (User(user), row)));
    old.0 = out;
}

fn scalar(state: &NamedCheckpoint, index: usize) -> Scalar {
    let at = EXCHANGE_SCALARS.iter().position(|field| field.index == index).expect("a scalar field");
    state.scalars[at].expect("a complete state")
}

fn scalar_mut(state: &mut NamedCheckpoint, index: usize) -> &mut Option<Scalar> {
    let at = EXCHANGE_SCALARS.iter().position(|field| field.index == index).expect("a scalar field");
    &mut state.scalars[at]
}

/// The place of `begin_block_logic_guard` among the guards.
fn begin_guard() -> usize {
    EXCHANGE_BUCKET_GUARDS.iter().position(|&index| index == 33).expect("field 33 is a guard")
}

/// The ledgers that a state gives, or why the engine cannot go on from it.
pub(crate) fn ledgers(state: &NamedCheckpoint, digest: [u8; 32]) -> Result<Ledgers, String> {
    let locus = &state.locus;
    let mut out = Ledgers::new(chain(locus.chn.name())?);
    // Moves of money before the start are in `ust`, which gives no cumLedger here.
    out.coverage = Coverage::default();

    let ctx = &locus.ctx;
    let freezes = ctx.hardfork.version.checked_sub(GENESIS_HARDFORK_VERSION).ok_or("hardfork version 0")?;
    out.hardfork = HardforkStart { freezes, height: ctx.hardfork_height };
    out.epochs.history.anchor = ctx.hardfork.round;
    out.freeze.height = match scalar(state, 13) {
        Scalar::U64(height) => Some(height),
        _ => None,
    };
    let time = |t: Timestamp| (t.packed_date, t.seconds, t.nanos);
    out.replay.time_ms = millis(time(ctx.time))?;
    out.replay.counters.attempts = locus.ctr.tn;
    out.replay.counters.admitted = locus.ctr.vn;
    for (user, row) in &locus.ust.rows {
        let (date, seconds, nanos) = words!(row.t);
        // `Ust` leaves out the time of 1970, which a new row has.
        let last_charge = (words!(row.t) != EPOCH).then_some(BlockClock { date, seconds, nanos });
        out.replay.usage.insert(user.0, ExpiryUsage { weight: row.upper_r, last_charge });
    }

    let agents = &state.agent_tracker;
    for (user, nonces) in &agents.address_to_nonce_set.0 {
        let ring = NonceRing::from_deserialized(nonces.iter().copied().collect()).map_err(|e| format!("{e:?}"))?;
        out.replay.rings.insert(user.0, ring);
    }
    let agent = |address: User, until: Option<(i32, u32, u32)>| {
        Ok::<_, String>(main_agent::MainAgent { address: address.0, valid_until: until.map(agent_words).transpose()? })
    };
    let tracker = &mut out.agents.0;
    for (user, row) in &agents.user_to_main_agent.0 {
        let row = agent(row.address, row.valid_until.as_ref().map(|t| words!(t)))?;
        tracker.agents.user_to_main_agent.push((user.0, row));
    }
    for (user, rows) in &agents.user_to_extra_agents.0 {
        let row = |row: &ExtraAgent| {
            let agent = agent(row.address, row.valid_until.as_ref().map(|t| words!(t)))?;
            Ok(main_agent::ExtraAgent { name: row.name.clone(), agent })
        };
        tracker.user_to_extra_agents.push((user.0, rows.iter().map(row).collect::<Result<_, String>>()?));
    }
    tracker.agents.linked.agent_to_user = agents.agent_to_user.0.iter().map(|(agent, user)| (agent.0, user.0)).collect();
    for (user, rows) in &agents.user_to_pending_agent_removals.0 {
        let rows = rows.0.iter().map(|(key, at)| Ok((key.0, agent_words(words!(at))?)));
        let rows = rows.collect::<Result<_, String>>()?;
        tracker.agents.linked.state.pending.push((user.0, rows));
    }

    let subs = &state.sub_account_tracker;
    let mut index = BTreeMap::new();
    for (owner, rows) in &subs.user_to_sub_accounts.0 {
        let row = |row: &node115_abci::state::named_checkpoint_typed::exchange::SubAccount| {
            index.insert(row.sub_account, *owner);
            // #115 does not store the time.
            SubAccount { address: row.sub_account.0, name: row.name.clone(), created_ms: 0 }
        };
        let rows: Vec<_> = rows.iter().map(row).collect();
        // The engine has no owners without sub-accounts. They stay in the file.
        if !rows.is_empty() {
            out.sub_accounts.0.insert(owner.0, rows);
        }
    }
    if index != subs.sub_account_to_master.0.iter().copied().collect() {
        return Err("the two maps of sub_account_tracker differ".into());
    }

    let names = state.maps.user_to_display_name.as_ref().expect("a complete state");
    out.settings.names = names.iter().map(|(user, name)| (user.0, name.clone())).collect();
    let evm = state.maps.user_to_evm_state.as_ref().expect("a complete state");
    out.settings.big_block_users = evm.iter().filter(|(_, row)| row.b).map(|(user, _)| user.0).collect();
    for (user, row) in state.maps.user_to_scheduled_cancel.as_ref().expect("a complete state") {
        let deadline = row.t.as_ref().map(|t| {
            let at = unpack(words!(t)).ok_or("a scheduled cancel out of range")?;
            Moment::new(at.num_days_from_ce(), at.num_seconds_from_midnight(), at.nanosecond())
                .ok_or("a scheduled cancel out of range")
        });
        out.scheduled_cancels.entries.insert(user.0, Entry { fired_count: row.n, deadline: deadline.transpose()? });
    }
    out.multi_sig = MultiSigUsers::from_state(state.trackers.multi_sig_tracker.clone().expect("a complete state"));
    let guard = state.guards.bucket[begin_guard()].expect("a complete state");
    out.begin_block.bucket_millis = guard.bucket_millis.get();
    out.begin_block.last_bucket = guard.last_bucket;
    out.restricted = locus.qus.iter().map(|user| user.0).collect();

    // Keep both identities and the relationship. The limited set of
    // actions on a named start still needs only account membership.
    use node115_abci::state::state_vaults::VaultRelationship;
    out.vaults.rows = locus
        .vlt
        .0
        .iter()
        .map(|(address, vault)| {
            let (mode, children) = match &vault.relationship {
                VaultRelationship::Normal => (0, BTreeSet::new()),
                VaultRelationship::Child => (1, BTreeSet::new()),
                VaultRelationship::Parent { child_addresses } => (2, child_addresses.iter().map(|key| key.0).collect()),
            };
            let row = Vault {
                address: vault.vault_user.0,
                leader: vault.leader.0,
                name: vault.name.clone(),
                closed: vault.is_closed,
                mode,
                children,
                ..Default::default()
            };
            (address.0, row)
        })
        .collect();
    for house in &locus.cls.0 {
        for (user, _) in &house.user_states.user_to_state.0 {
            out.perps.balances.entry(user.0).or_default();
        }
    }
    out.spot = SpotClearinghouse::default();
    out.spot.user_states = locus.scl.user_states.0.iter().map(|(user, _)| (user.0, BTreeMap::new())).collect();

    let prices = &mut out.perps.prices;
    let [last, until] = [state.times[0], state.times[1]].map(|at| {
        let (date, seconds, nanos) = words!(at.expect("a complete state"));
        [date as u32, seconds, nanos]
    });
    let Scalar::U64(until_height) = scalar(state, 17) else { return Err("post_only_until_height is not a number".into()) };
    prices.last_hlp_cancel = Some(last);
    prices.post_only_until = Some((until, until_height));

    let list = locus.cls.0.first().and_then(|house| match &house.moh {
        MainOrHip3::Main(_) => None,
        MainOrHip3::Hip3(hip) => hip.star.as_ref(),
    });
    let meta = &locus.scl.meta;
    let of_outcome = |token: u64| meta.outr.utd.contains(&token) || meta.outr.tto.0.iter().any(|&(key, _)| key == token);
    let classes = Classes {
        users: locus.ust.rows.iter().filter_map(|(user, row)| Some((user.0, row.s? == Side::V))).collect(),
        closed_pairs: (0..).zip(&meta.spot_infos).filter(|(_, info)| of_outcome(info.tokens.0)).map(|(pair, _)| pair).collect(),
        approved: list.map(|list| list.approved.iter().filter(|(_, row)| row.is_some()).map(|(user, _)| user.0).collect()),
    };

    let evm_enabled = scalar(state, 38) == Scalar::Bool(true);
    let orders = Orders::from_state(state);
    let staking = &state.c_staking;
    out.started = Some(Started {
        digest,
        evm_enabled,
        evm_users: BTreeSet::new(),
        previous_ms: 0,
        previous_ns: 0,
        current_ns: ctx.time.nanos % 1_000_000,
        orders,
        broadcasters: staking.broadcasters.iter().map(|user| user.0).collect(),
        signers: staking.validator_to_profile.iter().map(|(_, profile)| profile.signer.0).collect(),
        new_rings: Vec::new(),
        new_usage: Vec::new(),
        classes: Some(classes),
    });
    Ok(out)
}

/// The packed words of 1970-01-01T00:00:00 (`0x54a88c5`).
const EPOCH: (i32, u32, u32) = (0x00f6_401a, 0, 0);

fn new_ust_row() -> Result<UstRow, String> {
    Ok(UstRow {
        ln: Ln(0),
        upper_r: 0,
        c: Signed(0),
        p: Signed(0),
        t: date_time!(EPOCH),
        no: 0,
        f: Flag(false),
        r: 0,
        a: Abstraction::Default,
        s: None,
    })
}

/// Put what blocks changed into `state`, the one that the ledgers come from.
// INFERRED #115 RE-012-peer-ingress. Reuse this projection on the admitted
// in-memory checkpoint without creating or reopening a writable store.
pub(crate) fn update(state: &mut NamedCheckpoint, out: &Ledgers, height: u64, round: u64) -> Result<(), String> {
    let started = out.started.as_ref().ok_or("this state does not come from a state file")?;
    let classes = started.classes()?;
    let ctx = &mut state.locus.ctx;
    // Each block moves the clock (`check`), and the last two times are kept.
    match height.checked_sub(ctx.height).ok_or("the state is before its start")? {
        0 => {}
        blocks => {
            // INFERRED #115. Block one preserves the original three
            // words, including any fractional part already in the file.
            if blocks == 1 {
                ctx.prev_time = ctx.time;
            } else {
                ctx.prev_time = timestamp(started.previous_ms)?;
                ctx.prev_time.nanos += started.previous_ns;
            }
            ctx.time = timestamp(out.replay.time_ms)?;
            ctx.time.nanos += started.current_ns;
        }
    }
    (ctx.height, ctx.round) = (height, round);
    state.locus.ctr.tn = out.replay.counters.attempts;
    state.locus.ctr.vn = out.replay.counters.admitted;

    let mut usage = out.replay.usage.clone();
    for (user, row) in &mut state.locus.ust.rows {
        let used = usage.remove(&user.0).ok_or("a row of ust is gone")?;
        put_usage(row, used)?;
    }
    for &user in &started.new_usage {
        // A row that is charged nothing, for a bad nonce, is not in the ledger.
        let Some(used) = usage.remove(&user) else { continue };
        let mut row = new_ust_row()?;
        put_usage(&mut row, used)?;
        state.locus.ust.rows.push((User(user), row));
    }
    if !usage.is_empty() {
        return Err("a new row of ust without its place".into());
    }
    for (user, row) in &mut state.locus.ust.rows {
        row.s = classes.users.get(&user.0).map(|&v| if v { Side::V } else { Side::S });
    }
    started.orders.update(state)?;

    let prices = &out.perps.prices;
    let last = prices.last_hlp_cancel.ok_or("no time of the last HLP cancel")?;
    let (until, until_height) = prices.post_only_until.ok_or("no post-only period")?;
    for (at, [date, seconds, nanos]) in [last, until].into_iter().enumerate() {
        state.times[at] = Some(date_time!((date as i32, seconds, nanos)));
    }
    *scalar_mut(state, 17) = Some(Scalar::U64(until_height));

    let agents = &mut state.agent_tracker;
    let rings = out.replay.rings.iter().map(|(user, ring)| (*user, ring.iter().collect())).collect();
    merge(&mut agents.address_to_nonce_set, rings, &started.new_rings);
    let tracker = &out.agents.0;
    let mut rows = BTreeMap::new();
    for (user, row) in &tracker.agents.user_to_main_agent {
        let valid_until = match row.valid_until {
            Some(until) => Some(date_time!((until.0.get(), until.1, until.2))),
            None => None,
        };
        rows.insert(*user, MainAgent { valid_until, address: User(row.address) });
    }
    let order: Vec<_> = tracker.agents.user_to_main_agent.iter().map(|(user, _)| *user).collect();
    merge(&mut agents.user_to_main_agent, rows, &order);
    let mut rows = BTreeMap::new();
    for (user, extra) in &tracker.user_to_extra_agents {
        let mut list = Vec::new();
        for row in extra {
            let valid_until = match row.agent.valid_until {
                Some(until) => Some(date_time!((until.0.get(), until.1, until.2))),
                None => None,
            };
            list.push(ExtraAgent { name: row.name.clone(), valid_until, address: User(row.agent.address) });
        }
        rows.insert(*user, list);
    }
    merge(&mut agents.user_to_extra_agents, rows, &[]);
    let rows = tracker.agents.linked.agent_to_user.iter().map(|(agent, user)| (*agent, User(*user))).collect();
    merge(&mut agents.agent_to_user, rows, &[]);
    let mut rows = BTreeMap::new();
    for (user, pending) in &tracker.agents.linked.state.pending {
        // Both sets order pairs by address, then by time.
        let mut list = Vec::new();
        for (key, at) in pending {
            list.push((User(*key), date_time!((at.0.get(), at.1, at.2))));
        }
        rows.insert(*user, PendingRemovals(list));
    }
    merge(&mut agents.user_to_pending_agent_removals, rows, &[]);

    let names = out.settings.names.iter().map(|(user, name)| (User(*user), name.clone())).collect();
    state.maps.user_to_display_name = Some(names);
    let evm = state.maps.user_to_evm_state.as_mut().expect("a complete state");
    for user in &started.evm_users {
        let b = out.settings.big_block_users.contains(user);
        match evm.get_mut(&User(*user)) {
            Some(row) => row.b = b,
            None => drop(evm.insert(User(*user), EvmUserState { g: 0, t: 0, b, clock: date_time!(EPOCH) })),
        }
    }
    let mut scheduled = BTreeMap::new();
    for (user, entry) in &out.scheduled_cancels.entries {
        let t = match entry.deadline.map(Moment::fields) {
            Some((days, seconds, nanos)) => {
                let day = NaiveDate::from_num_days_from_ce_opt(days).ok_or("a scheduled cancel out of range")?;
                let time = NaiveTime::from_num_seconds_from_midnight_opt(seconds, nanos);
                let at = day.and_time(time.ok_or("a scheduled cancel out of range")?);
                let text = at.format("%Y-%m-%dT%H:%M:%S%.9f").to_string();
                Some(parse_time(&text).map_err(|_| "a time that #115 cannot read")?)
            }
            None => None,
        };
        scheduled.insert(User(*user), ScheduledCancel { t, n: entry.fired_count });
    }
    state.maps.user_to_scheduled_cancel = Some(scheduled);
    let signers = |(user, s): (&Address, &Signers)| {
        let authorized_users = s.members.iter().map(|member| User(*member)).collect();
        (User(*user), MultiSigSigners { authorized_users, threshold: s.threshold })
    };
    state.trackers.multi_sig_tracker = Some(out.multi_sig.0.iter().map(signers).collect());
    let guard = state.guards.bucket[begin_guard()].as_mut().expect("a complete state");
    guard.last_bucket = out.begin_block.last_bucket;
    Ok(())
}

fn put_usage(row: &mut UstRow, used: ExpiryUsage) -> Result<(), String> {
    row.upper_r = used.weight;
    if let Some(at) = used.last_charge {
        row.t = date_time!((at.date, at.seconds, at.nanos));
    }
    Ok(())
}

fn start_file(data_dir: &Path) -> PathBuf {
    data_dir.join(START_FILE)
}

/// Open `data_dir`, or start it from `file` if it has no state yet. A directory
/// that started from this very file goes on where it stopped.
pub fn open_from_state_file(chain: ChainName, data_dir: &Path, file: &Path) -> Result<NodeEngine, String> {
    if file.extension().is_none_or(|end| end != "rmp") {
        return Err(format!("{}: only .rmp state files can be read", file.display()));
    }
    let bytes = fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let digest = blake3_hash(&bytes);
    let mut engine = NodeEngine::open_or_restore(chain, data_dir).map_err(|e| e.to_string())?;
    if let Some(started) = engine.started() {
        if started.digest != digest {
            return Err(format!("{} started from another state file", data_dir.display()));
        }
        started.classes()?;
        // INFERRED #115. Old, unadvanced local ledgers did not record a
        // fractional starting clock. Do not treat that loss as zero when
        // admitting the first block within the same millisecond.
        if started.previous_ms == 0 && started.current_ns == 0 {
            let state = decode_named_checkpoint(&bytes).map_err(|e| e.to_string())?;
            let ctx = &state.locus.ctx;
            if ctx.height == engine.latest_height() && ctx.time.nanos % 1_000_000 != 0 {
                return Err("legacy checkpoint lost clock precision; start this file in a fresh directory".into());
            }
        }
        return Ok(engine);
    }
    if !engine.has_no_state() {
        return Err(format!("{} already has a state", data_dir.display()));
    }
    let failed = |e: String| format!("{}: {e}", file.display());
    let state = decode_named_checkpoint(&bytes).map_err(|e| failed(e.to_string()))?;
    if state.locus.chn.name() != engine.chain_display() {
        return Err(failed(format!("a state of {}, not of {}", state.locus.chn.name(), engine.chain_display())));
    }
    // Before anything is written, make sure that the engine can restore these
    // ledgers, and that the way back gives the same bytes.
    let ledgers = ledgers(&state, digest).map_err(failed)?;
    let ledgers = Ledgers::decode(chain, &ledgers.encode()).map_err(failed)?;
    let ctx = &state.locus.ctx;
    let mut back = state.clone();
    update(&mut back, &ledgers, ctx.height, ctx.round).map_err(failed)?;
    if back.encode().map_err(|e| failed(e.to_string()))? != bytes {
        return Err(failed("the engine cannot keep this state as it is".into()));
    }
    let copy = data_dir.join(format!("{START_FILE}.tmp"));
    let store = || {
        let mut out = fs::File::create(&copy)?;
        std::io::Write::write_all(&mut out, &bytes)?;
        out.sync_all()?;
        fs::rename(&copy, start_file(data_dir))
    };
    store().map_err(|e| format!("{}: {e}", copy.display()))?;
    engine.begin_from_state(ledgers, ctx.height, ctx.round).map_err(|e| e.to_string())?;
    engine.persist_checkpoint().map_err(|e| e.to_string())?;
    drop(engine);
    // From here on, a start and a resumption are the same.
    NodeEngine::open_or_restore(chain, data_dir).map_err(|e| e.to_string())
}

mod spot_meta;
pub(crate) mod gossip_auction;

struct InterestHistory {
    wei_decimals: u8,
    days: BTreeMap<
        node115_abci::state::named_checkpoint_typed::spot_clearing::Day,
        node115_abci::state::named_checkpoint_typed::spot_clearing::metadata::Aqav2DayHistory,
    >,
}

pub(crate) struct NamedSpot {
    metadata: Result<[String; 2], String>,
    histories: BTreeMap<u64, InterestHistory>,
    auctions: gossip_auction::Auctions,
}

fn named_spot(engine: &NodeEngine) -> Result<&NamedSpot, String> {
    let cache = &engine.named_spot_meta;
    if let Some(replies) = cache.get() {
        return Ok(replies);
    }
    // The file-start engine does not admit changes to these stores. Keep
    // failed reads retryable, and let ta2 stand independently of spot listings.
    let state = original_state(engine, engine.data_dir()).map_err(|_| "spot metadata source unavailable")?;
    Ok(cache.get_or_init(|| {
        let metadata = spot_meta::snapshot(&state, false).and_then(|public| {
            let detailed = spot_meta::snapshot(&state, true)?;
            Ok([public.to_json(false), detailed.to_json(true)])
        });
        let auctions = gossip_auction::from_state(&state);
        let meta = state.locus.scl.meta;
        // 0x2a37390 checks the token count, then 0x3c07600 rejects
        // excluded and outcome-linked tokens before the history lookup.
        let mut hidden = meta.outr.utd;
        hidden.extend(meta.outr.tto.0.into_iter().map(|(token, _)| token));
        let histories = meta.ta2.into_iter().filter_map(|(token, info)| {
            let row = meta.token_infos.get(usize::try_from(token).ok()?)?;
            if hidden.contains(&token) {
                return None;
            }
            Some((token, InterestHistory {
                wei_decimals: row.spec.wei_decimals.0,
                days: info.history,
            }))
        }).collect();
        NamedSpot { metadata, histories, auctions }
    }))
}

pub(crate) fn spot_metadata(engine: &NodeEngine, debug: bool) -> Result<String, String> {
    named_spot(engine)?.metadata.as_ref().map(|v| v[usize::from(debug)].clone()).map_err(Clone::clone)
}

// RE-012-i11361-interest-reply. 0x2a37270 selects the token before
// 0x2343d20 applies its wei precision to supply and interest, not rate.
pub(crate) fn interest_history(engine: &NodeEngine, token: u64) -> Result<String, String> {
    use info_api::response::extended::{Aqav2InterestDay, aqav2_interest_history_json, aqav2_interest_rows};
    use node115_base::date_time_display::Date;

    let meta = named_spot(engine)?;
    let Some(info) = meta.histories.get(&token) else {
        return Ok(aqav2_interest_history_json(None));
    };
    let mut days = Vec::with_capacity(info.days.len());
    for (day, row) in &info.days {
        let at = unpack((day.packed(), 0, 0)).ok_or("invalid interest date")?;
        let date = Date::new(at.year(), at.ordinal() as u16).ok_or("invalid interest day")?;
        days.push(Aqav2InterestDay {
            date,
            usdc_supply_wei: row.s.0,
            effective_rate: f64::from_bits(row.r.0),
            interest_wei: row.i.0,
            active: row.a,
        });
    }
    Ok(aqav2_interest_history_json(Some(&aqav2_interest_rows(info.wei_decimals, &days))))
}

fn original_state(engine: &NodeEngine, data_dir: &Path) -> Result<NamedCheckpoint, String> {
    let started = engine.started().ok_or("this state does not come from a state file")?;
    let path = start_file(data_dir);
    let failed = |e: String| format!("{}: {e}", path.display());
    let bytes = fs::read(&path).map_err(|e| failed(e.to_string()))?;
    let digest = blake3_hash(&bytes);
    if digest != started.digest {
        let digests = (format_hex_32(&digest), format_hex_32(&started.digest));
        return Err(failed(format!("its digest is {}, and the state needs {}", digests.0, digests.1)));
    }
    decode_named_checkpoint(&bytes).map_err(|e| failed(e.to_string()))
}

/// The state of `engine` as a #115 state file. See [`uses`] for what it advances.
pub fn write_state(engine: &NodeEngine, data_dir: &Path) -> Result<Vec<u8>, String> {
    let mut state = original_state(engine, data_dir)?;
    let path = start_file(data_dir);
    let failed = |e: String| format!("{}: {e}", path.display());
    update(&mut state, engine.ledgers(), engine.latest_height(), engine.latest_round()).map_err(failed)?;
    state.encode().map_err(|e| failed(e.to_string()))
}

impl NodeEngine {
    /// Whether the state came from a #115 state file.
    pub fn is_from_state_file(&self) -> bool {
        self.started().is_some()
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;

    #[test]
    fn named_vault_relationships_and_stored_addresses_survive_the_local_checkpoint() {
        let bytes = include_bytes!("../../../research/work-items/RE-009-node115-abci-named-checkpoint/populated.rmp");
        let state = decode_named_checkpoint(bytes).unwrap();
        let before = ledgers(&state, blake3_hash(bytes)).unwrap();
        let packed = before.encode();
        let after = Ledgers::decode(chain(state.locus.chn.name()).unwrap(), &packed).unwrap();
        assert_eq!(after.vaults, before.vaults);
        assert_eq!(after.encode(), packed);
        let parent = after.vaults.get(&[0xda; 20]).unwrap();
        assert_eq!(parent.address, [0x33; 20]);
        assert_eq!(parent.mode, 2);
        assert_eq!(parent.children, [[3; 20], [9; 20]].into());
        assert_eq!(after.vaults.get(&[4; 20]).unwrap().mode, 1);
    }

    #[test]
    fn precise_start_refuses_a_legacy_ledger_that_lost_the_initial_fraction() {
        let bytes = include_bytes!("../../../research/work-items/RE-009-node115-abci-named-checkpoint/populated.rmp");
        let mut state = decode_named_checkpoint(bytes).unwrap();
        state.locus.ctx.time.nanos = 77_000_005;
        let bytes = state.encode().unwrap();
        let mut old = ledgers(&state, blake3_hash(&bytes)).unwrap();
        old.started.as_mut().unwrap().current_ns = 0;
        let chain = chain(state.locus.chn.name()).unwrap();
        let home = std::env::temp_dir().join(format!("legacy-start-clock-{}", std::process::id()));
        fs::create_dir(&home).unwrap();
        let file = home.join("input.rmp");
        let data = home.join("data");
        fs::write(&file, &bytes).unwrap();
        let mut engine = NodeEngine::open_or_restore(chain, &data).unwrap();
        let ctx = &state.locus.ctx;
        engine.begin_from_state(old, ctx.height, ctx.round).unwrap();
        fs::write(start_file(&data), &bytes).unwrap();
        engine.persist_checkpoint().unwrap();
        drop(engine);
        let result = open_from_state_file(chain, &data, &file).err();
        fs::remove_dir_all(home).unwrap();
        assert!(result.as_deref().is_some_and(|e| e.contains("lost clock precision")), "{result:?}");
    }

    #[test]
    fn precise_clocks_keep_the_original_whole_millisecond_format() {
        let bytes = include_bytes!("../../../research/work-items/RE-009-node115-abci-named-checkpoint/populated.rmp");
        let state = decode_named_checkpoint(bytes).unwrap();
        let start = Started {
            digest: [42; 32], evm_enabled: true, evm_users: [[3; 20]].into(),
            previous_ms: 1_735_689_650_077, previous_ns: 0, current_ns: 0,
            // These are not in this section.
            classes: None,
            ..ledgers(&state, [42; 32]).unwrap().started.unwrap()
        };
        let row: Row = (start.digest, (true, (vec![[3; 20]], start.previous_ms)));
        let mut legacy = Vec::new();
        put(&mut legacy, Some(row.clone()));
        assert_eq!(Started::encode(None), [0]);
        // The orders follow. A ledger that ends before them is from an older hl-node.
        let whole = Started::encode(Some(&start));
        assert!(whole.starts_with(&legacy) && whole.len() > legacy.len());
        assert_eq!(Started::decode(&mut &whole[..]).unwrap(), Some(start.clone()));
        assert!(Started::decode(&mut &legacy[..]).unwrap_err().contains("fresh directory"));
        for (previous_ns, current_ns) in [(0, 1), (1, 0), (999_999, 999_998)] {
            let s = Started { previous_ns, current_ns, ..start.clone() };
            let mut bytes = Started::encode(Some(&s));
            assert_eq!(bytes[0], 2);
            for n in 0..bytes.len() {
                assert!(Started::decode(&mut &bytes[..n]).is_err());
            }
            bytes.extend([1, 0]);
            let mut input = &bytes[..];
            assert_eq!(Started::decode(&mut input).unwrap(), Some(s));
            assert_eq!(input, [1, 0]);
        }
        for (prev, now) in [(0u32, 0u32), (1_000_000, 0), (0, 1_000_000)] {
            let mut bytes = vec![2];
            put(&mut bytes, (row.clone(), prev, now));
            assert!(Started::decode(&mut &bytes[..]).is_err());
        }
    }
}

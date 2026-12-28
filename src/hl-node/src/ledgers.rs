//! Account state that blocks and gossip do not carry: staking balances and
//! withdrawals, spot balances, builder fee approvals, nonces, the block
//! lane, trigger orders, order books, running TWAPs, the bridge, the EVM
//! adapter, the replay checks of signed actions and the perpetual markets.
//!
//! The encoding is local to this engine. It is canonical, so one state has one
//! digest, and `decode` refuses any other spelling of that state.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use action_dispatch::{builder_approval, referral_code};
use bincode_fork::{Decode, Encode, decode_from_slice, encode_to_vec, standard};
use bridge::Bridge2State;
use clearinghouse::spot_clearinghouse::{
    SpotBalance, SpotClearinghouse, SpotTokenSpec, TokenGenesis,
};
use bridge::state_rmp::StateR;
use evm::{EvmAccountRecord, EvmStateAdapter};
use global_constants::ChainName;
use node115_base::bucket_guard::BucketGuard;
use node115_base::l1_map::L1Map;
use node115_assets::pdi::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_orderbook::matching::{Book, BookKind};
use node115_orderbook::OrderRelations;
use node115_orderbook::slab::{OrderBuilder, OrderRecord};
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::twap::{ActiveTwap, TwapEngine};
use node115_orderbook::twap_advance::{Moment, Order as TwapOrder, QueueEntry};
use node115_orderbook::Books;
use node115_orderbook::trigger::{Tpsl, TriggerBook, TriggerCondition, TriggerOrder};
use node115_staking::delegation::DelegationState;
use node115_staking::end_block::RewardCycle;
use node115_staking::jailing::JailingTime;
use node115_staking::link_staking_state::Link;
use node115_staking::validator_lifecycle::ValidatorLifecycleState;
use node115_staking::withdrawal_queue::{
    PendingWithdrawalSummary, QueuedWithdrawal, WithdrawalQueueState,
};

use crate::spot_trades::SpotTrades;
use crate::block_actions::ReplayLedger;
use crate::agents::Agents;
use crate::bridge_ledger;
use crate::cum_ledger::Coverage;
use crate::delegation;
use crate::epochs::EpochTracker;
use crate::global_votes::{DisabledNodes, Freeze};
use crate::hardfork::HardforkStart;
use crate::l1_validators::L1Validators;
use crate::l1_to_evm::L1ToEvm;
use crate::global_prices::PriceLedger;
use crate::l1_votes::{L1Votes, Outcomes};
use crate::perp_ledger::{OiCaps, PerpLedger};
use crate::fee_tiers::FeeTiers;
use crate::funding::Funding;
use crate::schedule_cancel::{self, Tracker};
use crate::trades::{ReferralLinks, Trading};
use crate::spot_send::TokenIds;
use crate::staking_rewards;
use crate::state_start::Started;
use crate::sub_accounts::SubAccounts;
use crate::user_vaults::Vaults;
use crate::multi_sig_users::MultiSigUsers;
use crate::quote_tokens::QuoteTokenState;
use crate::validators;

type Address = [u8; 20];
type Time = (i32, (u32, u32));
type Amounts = Vec<(Address, u64)>;
/// Identity, amounts, then client and peer identifiers of a trigger order.
type TriggerRow = ((u64, (Address, u8)), ((u64, u64), (u64, u64)), (Option<[u8; 16]>, Option<u64>));

/// Identity, sizes and time, then links to other orders.
type OrderRow = (
    (u64, (Address, u8)),
    ((u64, u64), (u64, u64)),
    (Option<[u8; 16]>, (Option<u64>, (Option<u64>, Vec<u64>))),
);
/// Whether spot, last trade price, then open interest cap and open interest.
type BookSettings = (bool, (Option<u64>, (Option<u64>, u64)));
/// Asset, settings, then the orders in queue order.
type BookRow = (u32, BookSettings, Vec<OrderRow>);
/// Client-ID tracker entries that differ from those the rows imply (the last
/// row with an owner and client ID). #115 keeps repeated client IDs, and a
/// removal can leave an older order without an entry.
type CloidRow = (u32, Vec<(Address, ([u8; 16], Option<u64>))>);
/// Asset and order ID, then the builder, its fee, and the shares of others.
type BuilderRow = ((u32, u64), (Address, (u64, Amounts)));
/// Identity, progress, then due time, duration bits and price tick.
type TwapRow = ((Address, (u64, u8)), (u64, (u64, u64)), (Time, (u64, u64)));

/// What users set with signed actions, and what changes no balance.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct AccountSettings {
    /// Whose EVM transactions go to the big blocks (`evmUserModify`).
    pub big_block_users: BTreeSet<Address>,
    pub names: BTreeMap<Address, String>,
}

pub(crate) struct Ledgers {
    pub withdrawals: WithdrawalQueueState,
    pub spot: SpotClearinghouse,
    /// Largest fee of each builder in units of 0.001%, by approving user.
    pub builder_approvals: builder_approval::Users,
    pub collected_builder_fees: BTreeMap<Address, u64>,
    pub nonces: L1Map<Address, u64>,
    /// The lane of the local block, not the choice of a user.
    pub using_big_blocks: bool,
    pub triggers: TriggerBook,
    pub books: Books<u32>,
    pub twaps: TwapEngine,
    /// Liquidation orders built so far. Their local oids count up from one.
    pub bole_orders: u64,
    pub bridge: Bridge2State,
    /// Its hashes are not stored; decoding computes them again.
    pub evm: EvmStateAdapter,
    pub replay: ReplayLedger,
    pub perps: PerpLedger,
    /// What `scheduleCancel` set, and how often it ran today.
    pub scheduled_cancels: Tracker,
    /// `begin_block_logic_guard`. #115 reads its period from the state. Without
    /// one, blocks do no begin-block work.
    pub begin_block: BucketGuard,
    /// Time of the last `usdSend` of each user, in units of 0.001 ms.
    pub usd_sends: BTreeMap<Address, u64>,
    pub token_ids: TokenIds,
    pub settings: AccountSettings,
    /// Per-quote fee credits, referrer rows and the independent code index.
    pub referrals: referral_code::State,
    pub referral_links: ReferralLinks,
    pub claims: crate::block_actions::Claims,
    pub coverage: Coverage,
    pub staking_links: BTreeMap<Address, Link>,
    /// Exchange +0xb78. Disabling trading leaves the relationship intact.
    pub restricted: BTreeSet<Address>,
    pub agents: Agents,
    /// Validators, and the stake that users gave them.
    pub delegations: DelegationState,
    /// Their profiles and signers, and who may register.
    pub validators: ValidatorLifecycleState,
    /// The stakes of earlier rounds, which give the epoch.
    pub epochs: EpochTracker,
    /// Who signs for the L1, and who votes on bridge deposits.
    pub l1_validators: L1Validators,
    /// `bridge2_withdraw_fee` of the main DEX, at +0x4c0, in 10^-6 USD.
    pub withdraw_fee: Option<u64>,
    pub sub_accounts: SubAccounts,
    pub vaults: Vaults,
    /// `multi_sig_tracker`.
    pub multi_sig: MultiSigUsers,
    /// `quote_token_to_status` and the first-enabled values (SpotMeta `+0x2e8`, `+0x2c8`).
    /// `None` until a state gives them: hl-node does not know them otherwise, and a
    /// `spotSend` whose fee they decide refuses the block.
    pub quote_tokens: Option<QuoteTokenState>,
    pub spot_trades: SpotTrades,
    /// The last height of the chain, and the votes on it.
    pub freeze: Freeze,
    pub hardfork: HardforkStart,
    /// The validators and node IPs that a vote disabled.
    pub disabled_nodes: DisabledNodes,
    pub deployment: Option<crate::perp_deploy::Deployment>,
    /// `validator_l1_vote_tracker`. `None` until a state gives it.
    pub l1_votes: Option<L1Votes>,
    /// `None` until a state gives them.
    pub outcomes: Option<Outcomes>,
    /// When stakers get rewards, and what is left to pay them.
    pub rewards: RewardCycle,
    /// What fills the queues of the EVM. `None` until a state gives it.
    pub l1_to_evm: Option<L1ToEvm>,
    /// Set if the state came from a #115 state file, of which this has a part.
    pub started: Option<Started>,
}

pub(crate) fn put<T: Encode>(out: &mut Vec<u8>, value: T) {
    out.extend(encode_to_vec(value, standard()).expect("ledger rows encode to memory"));
}

pub(crate) fn take<T: Decode>(input: &mut &[u8]) -> Result<T, String> {
    let (value, used) = decode_from_slice(input, standard()).map_err(|e| format!("{e:?}"))?;
    *input = &input[used..];
    Ok(value)
}

fn rows<K: Copy, V: Copy>(map: &BTreeMap<K, V>) -> Vec<(K, V)> {
    map.iter().map(|(key, value)| (*key, *value)).collect()
}

// Registration checks both maps separately. Rebuilding the code index from
// the referrer rows on restore would lose aliases and change conflict errors.
type ReferrerRow = (Address, (String, Vec<(Address, [u32; 3])>, (u64, u64, u64)));

fn encode_referrals(state: &referral_code::State) -> Vec<u8> {
    let mut out = Vec::new();
    let volumes = state.volume_rows.iter().map(|(user, amounts)| (*user, rows(amounts)));
    put(&mut out, volumes.collect::<Vec<_>>());
    let records = state.referrers.iter().map(|(user, record)| {
        let quota = (record.remaining, record.bucket, record.configured_quota);
        (*user, (record.code.clone(), rows(&record.history), quota))
    });
    put(&mut out, records.collect::<Vec<ReferrerRow>>());
    put(&mut out, state.codes.iter().map(|(code, user)| (code.clone(), *user)).collect::<Vec<_>>());
    out
}

fn decode_referrals(input: &mut &[u8]) -> Result<referral_code::State, String> {
    let volumes = take::<Vec<(Address, Vec<(u64, u64)>)>>(input)?;
    let records = take::<Vec<ReferrerRow>>(input)?;
    let codes = take::<Vec<(String, Address)>>(input)?;
    let volume_rows = volumes.into_iter().map(|(user, amounts)| (user, amounts.into_iter().collect())).collect();
    let mut referrers = BTreeMap::new();
    for (user, (code, history, (remaining, bucket, configured_quota))) in records {
        let history = history.into_iter().collect();
        referrers.insert(user, referral_code::Referrer { code, history, remaining, bucket, configured_quota });
    }
    Ok(referral_code::State { volume_rows, referrers, codes: codes.into_iter().collect() })
}

fn from_time(time: &JailingTime) -> Time {
    (time.major, (time.seconds, time.nanos))
}

fn to_time((major, (seconds, nanos)): Time) -> JailingTime {
    JailingTime { major, seconds, nanos }
}

fn trigger_row(order: &TriggerOrder) -> TriggerRow {
    let flags = [
        order.side == Side::Bid,
        order.reduce_only,
        order.is_position_tpsl,
        order.trigger.is_market,
        order.trigger.tpsl == Tpsl::Tp,
    ];
    (
        (order.oid, (order.user, bits(&flags))),
        ((order.limit_px.0, order.sz.0), (order.trigger.trigger_px.0, order.timestamp)),
        (order.cloid, order.peer_oid),
    )
}

/// Unknown flag bits are lost here and then refused as not canonical.
fn trigger_order(row: TriggerRow) -> TriggerOrder {
    let ((oid, (user, flags)), ((limit_px, sz), (trigger_px, timestamp)), (cloid, peer_oid)) = row;
    let set = |bit: u8| flags & (1 << bit) != 0;
    TriggerOrder {
        oid,
        user,
        side: if set(0) { Side::Bid } else { Side::Ask },
        limit_px: Px(limit_px),
        sz: Sz(sz),
        reduce_only: set(1),
        is_position_tpsl: set(2),
        trigger: TriggerCondition {
            is_market: set(3),
            trigger_px: Px(trigger_px),
            tpsl: if set(4) { Tpsl::Tp } else { Tpsl::Sl },
        },
        timestamp,
        cloid,
        peer_oid,
    }
}

fn bits(flags: &[bool]) -> u8 {
    flags.iter().enumerate().fold(0, |bits, (i, &set)| bits | u8::from(set) << i)
}

/// Unknown flag bits are lost in the functions below, as in `trigger_order`.
fn side(flags: u8) -> Side {
    if flags & 1 != 0 { Side::Bid } else { Side::Ask }
}

const TIFS: [Tif; 5] =
    [Tif::Alo, Tif::Ioc, Tif::Gtc, Tif::FrontendMarket, Tif::LiquidationMarket];

/// The flags hold side, reduce-only, then 0 or the `tif` tag plus 1.
fn order_row(order: &OrderRecord) -> OrderRow {
    let flags = bits(&[order.side == Side::Bid, order.reduce_only])
        | order.tif.map_or(0, |tif| tif.tag() + 1) << 2;
    (
        (order.oid, (order.user, flags)),
        ((order.limit_px.0, order.sz.0), (order.orig_sz.0, order.timestamp)),
        (order.cloid, (order.peer_oid, (order.parent_oid, order.child_oids.clone()))),
    )
}

fn order_record(row: OrderRow) -> OrderRecord {
    let (
        (oid, (user, flags)),
        ((limit_px, sz), (orig_sz, timestamp)),
        (cloid, (peer_oid, (parent_oid, child_oids))),
    ) = row;
    OrderRecord {
        oid,
        user,
        side: side(flags),
        limit_px: Px(limit_px),
        sz: Sz(sz),
        orig_sz: Sz(orig_sz),
        reduce_only: flags & 2 != 0,
        timestamp,
        tif: TIFS.into_iter().find(|tif| tif.tag() + 1 == flags >> 2),
        cloid,
        prev: None,
        next: None,
        peer_oid,
        parent_oid,
        child_oids,
        // OrderRow has no builder. Those that have one are in a section of their own.
        builder: None,
    }
}

fn book_row((asset, book): (&u32, &Book)) -> BookRow {
    let interest = (book.open_interest_cap().map(|sz| sz.0), book.open_interest().0);
    (
        *asset,
        (book.kind() == BookKind::Spot, (book.last_trade_px().map(|px| px.0), interest)),
        book.open_orders().into_iter().map(order_row).collect(),
    )
}

/// The builders of the orders in the books.
fn builder_rows(books: &Books<u32>) -> Vec<BuilderRow> {
    let mut out = Vec::new();
    for (asset, book) in books.iter() {
        for order in book.open_orders() {
            if let Some(OrderBuilder { recipient, fee, shares }) = &order.builder {
                out.push(((*asset, order.oid), (*recipient, (*fee, shares.clone()))));
            }
        }
    }
    out
}

fn cloid_rows(books: &Books<u32>) -> Vec<CloidRow> {
    let mut out = Vec::new();
    for (&asset, book) in books.iter() {
        let mut implied = BTreeMap::new();
        for order in book.open_orders() {
            if let Some(cloid) = order.cloid {
                implied.insert((order.user, cloid), order.oid);
            }
        }
        let actual = book.cloid_entries();
        let keys: BTreeSet<_> = implied.keys().chain(actual.keys()).copied().collect();
        let rows: Vec<_> = keys
            .into_iter()
            .filter(|key| implied.get(key) != actual.get(key))
            .map(|(user, cloid)| (user, (cloid, actual.get(&(user, cloid)).copied())))
            .collect();
        if !rows.is_empty() {
            out.push((asset, rows));
        }
    }
    out
}

fn book(settings: BookSettings, orders: Vec<OrderRow>) -> Result<Book, String> {
    let (spot, (last_px, (cap, interest))) = settings;
    let kind = if spot { BookKind::Spot } else { BookKind::Perp };
    let orders = orders.into_iter().map(order_record);
    let mut book = Book::from_open_orders(kind, last_px.map(Px), orders, &mut NoopOverflowSink)
        .map_err(|e| format!("{e:?}"))?;
    book.set_open_interest_cap(cap.map(Sz), Sz(interest));
    Ok(book)
}

fn moment((days, (seconds, nanos)): Time) -> Result<Moment, String> {
    Moment::new(days, seconds, nanos).ok_or_else(|| "invalid TWAP time".into())
}

fn put_twaps(out: &mut Vec<u8>, twaps: &TwapEngine) {
    let rows: Vec<TwapRow> = twaps
        .meta
        .iter()
        .filter_map(|(&(user, id), active)| {
            let order = twaps.tracker.users.get(&user)?.get(&id)?;
            let flags = bits(&[active.side == Side::Bid, active.reduce_only, active.randomize]);
            let (days, seconds, nanos) = order.due.fields();
            Some((
                (user, (id, flags)),
                (order.total, (order.filled, order.counter)),
                ((days, (seconds, nanos)), (order.duration.to_bits(), active.tick)),
            ))
        })
        .collect();
    put(out, rows);
    // The queue may name cancelled TWAPs, and reusing such an id makes the old
    // entry count again, so it cannot be rebuilt from the orders.
    let mut queue: Vec<_> = twaps.tracker.queue.iter().map(|Reverse(entry)| *entry).collect();
    queue.sort_unstable();
    put(
        out,
        queue
            .iter()
            .map(|e| ((e.days, (e.seconds, e.nanos)), (e.user, e.order_id)))
            .collect::<Vec<_>>(),
    );
}

fn take_twaps(input: &mut &[u8]) -> Result<TwapEngine, String> {
    let mut twaps = TwapEngine::new();
    for row in take::<Vec<TwapRow>>(input)? {
        let ((user, (twap_id, flags)), (total, (filled, counter)), (due, (duration, tick))) = row;
        let duration = f64::from_bits(duration);
        let order = TwapOrder { total, filled, duration, counter, due: moment(due)? };
        twaps.tracker.users.entry(user).or_default().insert(twap_id, order);
        twaps.meta.insert(
            (user, twap_id),
            ActiveTwap {
                twap_id,
                user,
                side: side(flags),
                reduce_only: flags & 2 != 0,
                randomize: flags & 4 != 0,
                tick,
            },
        );
    }
    for (due, (user, order_id)) in take::<Vec<(Time, (Address, u64))>>(input)? {
        let (days, seconds, nanos) = moment(due)?.fields();
        twaps.tracker.queue.push(Reverse(QueueEntry { days, seconds, nanos, user, order_id }));
    }
    Ok(twaps)
}

fn new_evm() -> EvmStateAdapter {
    let mut evm = EvmStateAdapter::new();
    evm.install_system_contract_markers();
    evm
}

/// Transient storage and warm slots end with their transaction. System accounts
/// are listed only when they differ from the ones every state begins with.
fn encode_evm(evm: &EvmStateAdapter) -> Vec<u8> {
    let (mut out, initial) = (Vec::new(), new_evm());
    put(
        &mut out,
        evm.accounts()
            .filter(|(user, account)| initial.account(user) != Some(account))
            .map(|(user, a)| (*user, (a.nonce, a.balance), a.code_hash))
            .collect::<Vec<_>>(),
    );
    put(&mut out, evm.contracts().map(|(hash, code)| (*hash, code.clone())).collect::<Vec<_>>());
    put(&mut out, evm.storage().map(|(slot, value)| (*slot, *value)).collect::<Vec<_>>());
    out
}

fn take_evm(input: &mut &[u8]) -> Result<EvmStateAdapter, String> {
    let mut evm = new_evm();
    for (user, (nonce, balance), code_hash) in
        take::<Vec<(Address, (u64, u128), [u8; 32])>>(input)?
    {
        evm.set_account(user, EvmAccountRecord { nonce, balance, code_hash });
    }
    for (hash, code) in take::<Vec<([u8; 32], Vec<u8>)>>(input)? {
        evm.insert_code(hash, code);
    }
    for ((user, slot), value) in take::<Vec<((Address, [u8; 32]), [u8; 32])>>(input)? {
        evm.sstore(user, slot, value);
    }
    evm.end_transaction();
    Ok(evm)
}

impl Ledgers {
    pub fn new(chain: ChainName) -> Self {
        Self {
            withdrawals: WithdrawalQueueState::default(),
            spot: SpotClearinghouse::default(),
            builder_approvals: BTreeMap::new(),
            collected_builder_fees: BTreeMap::new(),
            nonces: L1Map::default(),
            using_big_blocks: false,
            triggers: TriggerBook::default(),
            books: Books::new(),
            twaps: TwapEngine::new(),
            bole_orders: 0,
            bridge: bridge_ledger::empty(chain),
            evm: new_evm(),
            replay: ReplayLedger::default(),
            perps: PerpLedger::default(),
            scheduled_cancels: Tracker::default(),
            begin_block: BucketGuard::new(0),
            usd_sends: BTreeMap::new(),
            token_ids: TokenIds::new(),
            settings: AccountSettings::default(),
            referrals: referral_code::State::default(),
            referral_links: ReferralLinks::default(),
            claims: Default::default(),
            coverage: Coverage::genesis(),
            staking_links: BTreeMap::new(),
            restricted: BTreeSet::new(),
            agents: Agents::new(),
            delegations: DelegationState::default(),
            validators: ValidatorLifecycleState::default(),
            epochs: EpochTracker::default(),
            l1_validators: L1Validators::default(),
            withdraw_fee: None,
            sub_accounts: SubAccounts::default(),
            vaults: Vaults::default(),
            multi_sig: MultiSigUsers::default(),
            quote_tokens: None,
            freeze: Freeze::default(),
            hardfork: HardforkStart::default(),
            disabled_nodes: DisabledNodes::default(),
            deployment: None,
            spot_trades: SpotTrades::default(),
            l1_votes: None,
            outcomes: None,
            rewards: RewardCycle::default(),
            l1_to_evm: None,
            started: None,
        }
    }

    /// Empty when there is nothing to record, which keeps the state root of a
    /// checkpoint written before ledgers were stored.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let queue = &self.withdrawals;
        put(&mut out, rows(&queue.user_balances));
        put(&mut out, queue.long_term_lockups.iter().map(|(u, t)| (*u, from_time(t))).collect::<Vec<_>>());
        put(
            &mut out,
            queue
                .pending_by_user
                .iter()
                .map(|(user, row)| (*user, (row.pending_wei, row.pending_count)))
                .collect::<Vec<_>>(),
        );
        put(
            &mut out,
            queue
                .queue_by_maturity
                .iter()
                .map(|(time, due)| (from_time(time), due.iter().map(|w| (w.user, w.wei)).collect()))
                .collect::<Vec<(Time, Amounts)>>(),
        );

        let spot = &self.spot;
        put(
            &mut out,
            spot.tokens
                .iter()
                .map(|t| (t.name.clone(), (t.sz_decimals, t.wei_decimals)))
                .collect::<Vec<_>>(),
        );
        put(
            &mut out,
            spot.user_states
                .iter()
                .map(|(user, tokens)| {
                    let tokens = tokens.iter().map(|(t, b)| (*t, (b.total, (b.hold, b.entry_ntl))));
                    (*user, tokens.collect())
                })
                .collect::<Vec<(Address, Vec<_>)>>(),
        );
        put(
            &mut out,
            spot.token_to_genesis
                .iter()
                .map(|(token, genesis)| {
                    let existing = rows(&genesis.existing_token_balances);
                    let blocked: Vec<_> = genesis.blacklist_users.iter().copied().collect();
                    (*token, (rows(&genesis.user_balances), (existing, blocked)))
                })
                .collect::<Vec<_>>(),
        );
        put(&mut out, rows(&spot.token_to_max_supply));
        put(&mut out, rows(&spot.token_fees_collected));
        put(&mut out, spot.spot_dusting_opted_out_users.iter().copied().collect::<Vec<_>>());

        put(
            &mut out,
            self.builder_approvals
                .iter()
                .map(|(user, fees)| (*user, rows(fees)))
                .collect::<Vec<(Address, Amounts)>>(),
        );
        put(&mut out, rows(&self.collected_builder_fees));
        let mut nonces: Amounts = self.nonces.iter().map(|(user, nonce)| (*user, *nonce)).collect();
        nonces.sort_unstable();
        put(&mut out, nonces);
        put(&mut out, self.using_big_blocks);
        put(&mut out, self.triggers.iter().map(trigger_row).collect::<Vec<_>>());

        // Empty vectors, zero and an unset flag are all zero bytes. Empty
        // sections at the end are left out, which keeps the bytes of
        // checkpoints written before a section existed.
        let mut markets = Vec::new();
        put(&mut markets, self.books.iter().map(book_row).collect::<Vec<_>>());
        put_twaps(&mut markets, &self.twaps);
        put(&mut markets, self.bole_orders);
        let mut guard = Vec::new();
        put(&mut guard, (self.begin_block.bucket_millis, self.begin_block.last_bucket));
        let mut usd_sends = Vec::new();
        put(&mut usd_sends, rows(&self.usd_sends));
        let mut token_ids = Vec::new();
        put(&mut token_ids, rows(&self.token_ids));
        let mut settings = Vec::new();
        put(&mut settings, self.settings.big_block_users.iter().copied().collect::<Vec<_>>());
        put(&mut settings, self.settings.names.iter().map(|(u, n)| (*u, n.clone())).collect::<Vec<_>>());
        let mut withdraw_fee = Vec::new();
        put(&mut withdraw_fee, self.withdraw_fee);
        let mut cloids = Vec::new();
        put(&mut cloids, cloid_rows(&self.books));
        let mut quote_tokens = Vec::new();
        put(&mut quote_tokens, self.quote_tokens.as_ref().map(|q| (rows(&q.status), rows(&q.first_enabled))));
        let mut sections = vec![
            out,
            markets,
            bridge_ledger::encode(&self.bridge),
            encode_evm(&self.evm),
            self.replay.encode(),
            self.perps.encode(),
            guard,
            usd_sends,
            token_ids,
            settings,
            self.agents.encode(),
            self.perps.encode_leverages(),
            delegation::encode(&self.delegations),
            validators::encode(&self.validators),
            self.epochs.encode(),
            Trading::encode(self.perps.trading.as_ref()),
            schedule_cancel::encode(&self.scheduled_cancels),
            Funding::encode(self.perps.trading.as_ref().and_then(|trading| trading.funding.as_ref())),
            self.l1_validators.encode(),
            withdraw_fee,
            FeeTiers::encode(self.perps.trading.as_ref().and_then(|trading| trading.fee_tiers.as_ref())),
            self.sub_accounts.encode(),
            self.vaults.encode(),
            cloids,
            self.multi_sig.encode(),
            quote_tokens,
            bridge_ledger::encode_statistics(&self.bridge),
            encode_referrals(&self.referrals),
            self.referral_links.encode(),
            self.claims.encode(),
            {
                let rows: Vec<_> = self.staking_links.iter().map(|(&key, row)| (key, row.tag, row.peer)).collect();
                let mut links = Vec::new();
                put(&mut links, rows);
                links
            },
            {
                let mut keys = Vec::new();
                put(&mut keys, self.restricted.iter().copied().collect::<Vec<_>>());
                keys
            },
            self.freeze.encode(),
            crate::perp_deploy::Deployment::encode(self.deployment.as_ref()),
            self.disabled_nodes.encode(),
            L1Votes::encode(self.l1_votes.as_ref()),
            crate::perp_deploy::Deployment::encode_tokens(self.deployment.as_ref()),
            {
                let mut out = Vec::new();
                put(&mut out, (self.freeze.withdrawals_stopped, crate::global_votes::pair(&self.bridge.r)));
                out
            },
            self.hardfork.encode(),
            self.perps.oi_caps.encode(),
        ];
        let zeros = |bytes: &Vec<u8>| bytes.iter().all(|&byte| byte == 0);
        let halted = self.perps.encode_halted();
        let epoch_histories = self.epochs.encode_histories();
        let post_only = self.perps.prices.encode_post_only();
        let hlp_cancel = self.perps.prices.encode_hlp_cancel();
        let classes = Started::encode_classes(self.started.as_ref());
        let spot_trades = self.spot_trades.encode();
        let mut order_builders = Vec::new();
        put(&mut order_builders, builder_rows(&self.books));
        let reserved = self.replay.encode_reserved();
        // No file at all is the state before the first block, which counts every move.
        let last = [
            Outcomes::encode(self.outcomes.as_ref()),
            staking_rewards::encode(&self.rewards),
            L1ToEvm::encode(self.l1_to_evm.as_ref()),
            self.perps.prices.encode(),
            Started::encode(self.started.as_ref()),
        ];
        let later = [&halted, &epoch_histories, &post_only, &hlp_cancel, &classes, &order_builders, &spot_trades, &reserved];
        if !sections.iter().chain(&last).chain(later).all(zeros) {
            sections.push(self.coverage.encode());
            sections.extend(last);
            // Whether rows are recorded has two bytes, so that a file cut by one is refused. It is set in
            // the state before the first block, so it is no reason to write a file.
            sections.push(u16::from(self.coverage.rows).to_le_bytes().into());
            sections.push(halted);
            sections.push(epoch_histories);
            sections.push(post_only);
            sections.push(hlp_cancel);
            sections.push(classes);
            sections.push(order_builders);
            sections.push(spot_trades);
            sections.push(self.vaults.encode_relationships());
            // The reserve comes after it, so it is written also when it is empty.
            sections.push(self.l1_to_evm.as_ref().map_or_else(|| L1ToEvm::default().encode_failed(), L1ToEvm::encode_failed));
            sections.push(reserved);
        }
        while sections.last().is_some_and(zeros) {
            sections.pop();
        }
        sections.concat()
    }

    pub fn decode(chain: ChainName, bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() {
            return Ok(Self::new(chain));
        }
        let mut input = bytes;
        let mut out = Self { coverage: Coverage::default(), ..Self::new(chain) };
        let input = &mut input;
        let queue = &mut out.withdrawals;
        queue.user_balances = take::<Amounts>(input)?.into_iter().collect();
        queue.long_term_lockups =
            take::<Vec<(Address, Time)>>(input)?.into_iter().map(|(u, t)| (u, to_time(t))).collect();
        queue.pending_by_user = take::<Vec<(Address, (u64, u64))>>(input)?
            .into_iter()
            .map(|(user, (pending_wei, pending_count))| {
                (user, PendingWithdrawalSummary { pending_wei, pending_count })
            })
            .collect();
        queue.queue_by_maturity = take::<Vec<(Time, Amounts)>>(input)?
            .into_iter()
            .map(|(time, due)| {
                let due = due.into_iter().map(|(user, wei)| QueuedWithdrawal { user, wei });
                (to_time(time), due.collect())
            })
            .collect();

        let spot = &mut out.spot;
        spot.tokens = take::<Vec<(String, (u8, u8))>>(input)?
            .into_iter()
            .map(|(name, (sz_decimals, wei_decimals))| SpotTokenSpec { name, sz_decimals, wei_decimals })
            .collect();
        spot.user_states = take::<Vec<(Address, Vec<(usize, (u64, (u64, u64)))>)>>(input)?
            .into_iter()
            .map(|(user, tokens)| {
                let tokens = tokens.into_iter().map(|(token, (total, (hold, entry_ntl)))| {
                    (token, SpotBalance { total, hold, entry_ntl })
                });
                (user, tokens.collect())
            })
            .collect();
        spot.token_to_genesis =
            take::<Vec<(usize, (Amounts, (Vec<(usize, u64)>, Vec<Address>)))>>(input)?
                .into_iter()
                .map(|(token, (users, (existing, blocked)))| {
                    let genesis = TokenGenesis {
                        user_balances: users.into_iter().collect(),
                        existing_token_balances: existing.into_iter().collect(),
                        blacklist_users: blocked.into_iter().collect(),
                    };
                    (token, genesis)
                })
                .collect();
        spot.token_to_max_supply = take::<Vec<(usize, u64)>>(input)?.into_iter().collect();
        spot.token_fees_collected = take::<Vec<(usize, u64)>>(input)?.into_iter().collect();
        spot.spot_dusting_opted_out_users =
            take::<Vec<Address>>(input)?.into_iter().collect::<BTreeSet<_>>();

        out.builder_approvals = take::<Vec<(Address, Amounts)>>(input)?
            .into_iter()
            .map(|(user, fees)| (user, fees.into_iter().collect()))
            .collect();
        out.collected_builder_fees = take::<Amounts>(input)?.into_iter().collect();
        for (user, nonce) in take::<Amounts>(input)? {
            out.nonces.insert(user, nonce);
        }
        out.using_big_blocks = take(input)?;
        for row in take::<Vec<TriggerRow>>(input)? {
            out.triggers.insert(trigger_order(row));
        }
        if !input.is_empty() {
            for (asset, settings, orders) in take::<Vec<BookRow>>(input)? {
                *out.books.entry_or_default(asset) = book(settings, orders)?;
            }
            out.twaps = take_twaps(input)?;
            out.bole_orders = take(input)?;
        }
        if !input.is_empty() {
            out.bridge = bridge_ledger::decode(chain, input)?;
        }
        if !input.is_empty() {
            out.evm = take_evm(input)?;
        }
        if !input.is_empty() {
            out.replay = ReplayLedger::decode(input)?;
        }
        if !input.is_empty() {
            out.perps = PerpLedger::decode(input)?;
        }
        if !input.is_empty() {
            (out.begin_block.bucket_millis, out.begin_block.last_bucket) = take(input)?;
        }
        if !input.is_empty() {
            out.usd_sends = take::<Amounts>(input)?.into_iter().collect();
        }
        if !input.is_empty() {
            out.token_ids = take::<Vec<([u8; 16], usize)>>(input)?.into_iter().collect();
        }
        if !input.is_empty() {
            out.settings.big_block_users = take::<Vec<Address>>(input)?.into_iter().collect();
            out.settings.names = take::<Vec<(Address, String)>>(input)?.into_iter().collect();
        }
        if !input.is_empty() {
            out.agents = Agents::decode(input)?;
        }
        if !input.is_empty() {
            out.perps.decode_leverages(input)?;
        }
        if !input.is_empty() {
            out.delegations = delegation::decode(input)?;
        }
        if !input.is_empty() {
            out.validators = validators::decode(input)?;
        }
        if !input.is_empty() {
            out.epochs = EpochTracker::decode(input)?;
        }
        if !input.is_empty() {
            out.perps.trading = Trading::decode(input)?;
        }
        if !input.is_empty() {
            out.scheduled_cancels = schedule_cancel::decode(input)?;
        }
        if !input.is_empty()
            && let Some(funding) = Funding::decode(input)?
        {
            out.perps.trading.as_mut().ok_or("funding without trades")?.funding = Some(funding);
        }
        if !input.is_empty() {
            out.l1_validators = L1Validators::decode(input)?;
        }
        if !input.is_empty() {
            out.withdraw_fee = take(input)?;
        }
        if !input.is_empty()
            && let Some(tiers) = FeeTiers::decode(input)?
        {
            out.perps.trading.as_mut().ok_or("fees without trades")?.fee_tiers = Some(tiers);
        }
        if !input.is_empty() {
            out.sub_accounts = SubAccounts::decode(input)?;
        }
        if !input.is_empty() {
            out.vaults = Vaults::decode(input)?;
        }
        if !input.is_empty() {
            for (asset, rows) in take::<Vec<CloidRow>>(input)? {
                let book = out.books.get_mut(&asset).ok_or("client IDs without a book")?;
                for (user, (cloid, oid)) in rows {
                    // The tracker also names stored trigger orders, which
                    // do not rest in the book (`Book::track_cloid`).
                    let stored = oid.is_some_and(|oid| {
                        out.triggers
                            .get(oid)
                            .is_some_and(|order| order.user == user && order.cloid == Some(cloid))
                    });
                    if stored {
                        book.track_cloid(user, cloid, oid.unwrap());
                    } else if !book.set_cloid_entry(user, cloid, oid) {
                        return Err("client ID entry names no such order".into());
                    }
                }
            }
        }
        if !input.is_empty() {
            out.multi_sig = MultiSigUsers::decode(input)?;
        }
        if !input.is_empty() {
            type Rows = (Vec<(usize, u8)>, Vec<(usize, [u8; 12])>);
            out.quote_tokens = take::<Option<Rows>>(input)?.map(|(status, first)| QuoteTokenState {
                status: status.into_iter().collect(),
                first_enabled: first.into_iter().collect(),
            });
        }
        if !input.is_empty() {
            bridge_ledger::decode_statistics(&mut out.bridge, input)?;
        }
        if !input.is_empty() {
            out.referrals = decode_referrals(input)?;
        }
        if !input.is_empty() {
            out.referral_links = ReferralLinks::decode(input)?;
        }
        if !input.is_empty() {
            out.claims = crate::block_actions::Claims::decode(input)?;
        }
        if !input.is_empty() {
            for (key, tag, peer) in take::<Vec<(Address, u8, Address)>>(input)? {
                if tag > 2 || key == peer {
                    return Err("invalid staking link".into());
                }
                out.staking_links.insert(key, Link { tag, peer });
            }
            // Requests may compete for one peer. Only finalized links are reciprocal.
            for (&key, &Link { tag, peer }) in &out.staking_links {
                if tag != 0 && out.staking_links.get(&peer) != Some(&Link { tag: 3 - tag, peer: key }) {
                    return Err("incomplete staking link".into());
                }
            }
        }
        if !input.is_empty() {
            out.restricted = take::<Vec<Address>>(input)?.into_iter().collect();
        }
        if !input.is_empty() {
            out.freeze = Freeze::decode(input)?;
        }
        if !input.is_empty() {
            out.deployment = crate::perp_deploy::Deployment::decode(input, chain, &out.perps, &out.spot)?;
        }
        if !input.is_empty() {
            out.disabled_nodes = DisabledNodes::decode(input)?;
        }
        if !input.is_empty() {
            out.l1_votes = L1Votes::decode(input)?;
        }
        if !input.is_empty() {
            crate::perp_deploy::Deployment::decode_tokens(out.deployment.as_mut(), input, &out.spot)?;
        }
        if !input.is_empty() {
            let (stopped, reserve): (bool, Option<(u64, u64)>) = take(input)?;
            out.freeze.withdrawals_stopped = stopped;
            out.bridge.r = reserve.map_or(StateR::B, |(i, a)| StateR::C { i, a });
        }
        if !input.is_empty() {
            out.hardfork = HardforkStart::decode(input)?;
        }
        if !input.is_empty() {
            out.perps.oi_caps = OiCaps::decode(input)?;
        }
        if !input.is_empty() {
            out.coverage = Coverage::decode(input)?;
        }
        if !input.is_empty() {
            out.outcomes = Outcomes::decode(input)?;
        }
        if !input.is_empty() {
            out.rewards = staking_rewards::decode(input)?;
        }
        if !input.is_empty() {
            out.l1_to_evm = L1ToEvm::decode(input)?;
        }
        if !input.is_empty() {
            out.perps.prices = PriceLedger::decode(input)?;
        }
        if !input.is_empty() {
            out.started = Started::decode(input)?;
        }
        if !input.is_empty() {
            out.coverage.rows = take::<[u8; 2]>(input)? == [1, 0];
        }
        if !input.is_empty() {
            out.perps.decode_halted(input)?;
        }
        if !input.is_empty() {
            out.epochs.decode_histories(input)?;
        }
        if !input.is_empty() {
            out.perps.prices.decode_post_only(input)?;
        }
        if !input.is_empty() {
            out.perps.prices.decode_hlp_cancel(input)?;
        }
        if !input.is_empty() {
            Started::decode_classes(out.started.as_mut(), input)?;
        }
        if !input.is_empty() {
            for ((asset, oid), (recipient, (fee, shares))) in take::<Vec<BuilderRow>>(input)? {
                let book = out.books.get_mut(&asset).ok_or("a builder without a book")?;
                let user = book.get_order(oid).ok_or("a builder without an order")?.user;
                let order = book.find_order_mut(&user, oid).ok_or("a builder without an order")?;
                order.builder = Some(OrderBuilder { recipient, fee, shares });
            }
        }
        if !input.is_empty() {
            out.spot_trades = SpotTrades::decode(input)?;
        }
        if !input.is_empty() {
            out.vaults.decode_relationships(input)?;
        }
        if !input.is_empty() {
            let mut none = L1ToEvm::default();
            out.l1_to_evm.as_mut().unwrap_or(&mut none).decode_failed(input)?;
            if !none.failed.is_empty() {
                return Err("failed transfers without EVM state".into());
            }
        }
        if !input.is_empty() {
            out.replay.decode_reserved(input)?;
        }
        // Trailing bytes, repeated keys and unsorted rows all fail here.
        if out.encode() != bytes {
            return Err("ledger encoding is not canonical".into());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge::dvs::DvsValue;
    use bridge::finalize_vote::FinalizationAction;
    use bridge::{
        BridgeTime, DepositElectorate, DepositVotePayload, DepositVoter, EthEventId,
        Node115BridgeEvent, ValidatorSetSnapshot, ValidatorStake,
    };

    const CHAIN: ChainName = ChainName::Testnet;

    fn decode(bytes: &[u8]) -> Result<Ledgers, String> {
        Ledgers::decode(CHAIN, bytes)
    }

    fn full() -> Ledgers {
        let mut l = Ledgers::new(CHAIN);
        l.spot_trades = SpotTrades {
            open_pairs: [3, 170].into(),
            volumes: [([171; 20], (172, 173))].into(),
            days: [(([171; 20], 174), (175, 176))].into(),
            totals: [(174, (177, 178))].into(),
        };
        let time = JailingTime { major: -3, seconds: 4, nanos: 5 };
        l.withdrawals.user_balances.insert([1; 20], u64::MAX);
        l.withdrawals.long_term_lockups.insert([2; 20], time);
        l.withdrawals
            .pending_by_user
            .insert([3; 20], PendingWithdrawalSummary { pending_wei: 6, pending_count: 2 });
        l.withdrawals.queue_by_maturity.insert(
            time,
            vec![QueuedWithdrawal { user: [3; 20], wei: 4 }, QueuedWithdrawal { user: [3; 20], wei: 2 }],
        );
        l.spot.tokens.push(SpotTokenSpec { name: "USDC".into(), sz_decimals: 8, wei_decimals: 8 });
        l.spot
            .user_states
            .entry([4; 20])
            .or_default()
            .insert(0, SpotBalance { total: 9, hold: 8, entry_ntl: 7 });
        l.spot.token_to_genesis.insert(
            1,
            TokenGenesis {
                user_balances: [([5; 20], 10)].into(),
                existing_token_balances: [(0, 11)].into(),
                blacklist_users: [[6; 20]].into(),
            },
        );
        l.spot.token_to_max_supply.insert(1, 12);
        l.spot.token_fees_collected.insert(0, 13);
        l.spot.spot_dusting_opted_out_users.insert([7; 20]);
        l.builder_approvals.insert([8; 20], BTreeMap::from([([9; 20], u64::MAX)]));
        // A removal leaves an empty row.
        l.builder_approvals.insert([9; 20], BTreeMap::new());
        l.collected_builder_fees.insert([9; 20], 14);
        l.nonces.insert([0xb; 20], 16);
        l.nonces.insert([0xa; 20], 15);
        for (oid, set) in [(17, true), (18, false)] {
            l.triggers.insert(TriggerOrder {
                oid,
                user: [0xc; 20],
                side: if set { Side::Bid } else { Side::Ask },
                limit_px: Px(19),
                sz: Sz(20),
                reduce_only: !set,
                is_position_tpsl: set,
                trigger: TriggerCondition {
                    is_market: !set,
                    trigger_px: Px(21),
                    tpsl: if set { Tpsl::Tp } else { Tpsl::Sl },
                },
                timestamp: 22,
                cloid: set.then_some([23; 16]),
                peer_oid: (!set).then_some(17),
            });
        }
        let order = |oid, side, px, cloid: Option<_>| OrderRecord {
            oid,
            user: [0xd; 20],
            side,
            limit_px: Px(px),
            sz: Sz(24),
            orig_sz: Sz(25),
            reduce_only: side == Side::Ask,
            timestamp: 26,
            tif: cloid.map(|_| Tif::LiquidationMarket),
            cloid,
            prev: None,
            next: None,
            peer_oid: Some(27),
            parent_oid: Some(28),
            child_oids: vec![29, 30],
            builder: None,
        };
        let orders = [
            order(33, Side::Bid, 31, None),
            order(32, Side::Bid, 31, Some([34; 16])),
            order(35, Side::Ask, 36, None),
        ];
        let mut book =
            Book::from_open_orders(BookKind::Spot, Some(Px(37)), orders, &mut NoopOverflowSink)
                .unwrap();
        book.set_open_interest_cap(Some(Sz(38)), Sz(39));
        *l.books.entry_or_default(40) = book;
        for (twap_id, set) in [(41, true), (42, false)] {
            let active = ActiveTwap {
                twap_id,
                user: [0xe; 20],
                side: if set { Side::Bid } else { Side::Ask },
                reduce_only: !set,
                randomize: set,
                tick: 43,
            };
            l.twaps.add_twap(active, Sz(44), 600.5, Moment::new(45, 46, 47).unwrap());
        }
        // Leaves its queue entry behind.
        l.twaps.cancel_twap([0xe; 20], 42).unwrap();
        l.bole_orders = 48;
        l.bridge = full_bridge();
        l.evm.set_account([67; 20], EvmAccountRecord { nonce: 68, balance: u128::MAX, code_hash: [0; 32] });
        l.evm.set_contract([69; 20], [70; 32], vec![71, 0]);
        l.evm.set_contract(evm::system::CORE_WRITER_ADDRESS, [72; 32], vec![]);
        l.evm.insert_code([73; 32], vec![74]);
        l.evm.sstore([69; 20], [75; 32], [76; 32]);
        l.evm.end_transaction();
        l.replay = ReplayLedger::sample();
        l.perps = PerpLedger::sample();
        l.begin_block = BucketGuard { bucket_millis: 77, last_bucket: 78 };
        l.usd_sends = [([79; 20], 80), ([81; 20], 82)].into();
        l.token_ids = [([83; 16], 1), ([84; 16], 0)].into();
        l.settings.big_block_users = [[85; 20], [86; 20]].into();
        l.settings.names = [([87; 20], "name".into())].into();
        l.agents = Agents::sample();
        l.delegations = delegation::sample();
        l.validators = validators::sample();
        l.epochs = EpochTracker::sample();
        l.scheduled_cancels = schedule_cancel::sample();
        l.l1_validators = L1Validators::sample();
        l.withdraw_fee = Some(1_000_000);
        l.sub_accounts = SubAccounts::sample();
        l.vaults = Vaults::sample();
        l.multi_sig = MultiSigUsers::sample();
        l.quote_tokens = Some(QuoteTokenState {
            status: [(0, 0), (2, 1), (3, 0)].into(),
            first_enabled: [(2, [0x40; 12]), (3, [0x41; 12])].into(),
        });
        l.freeze = Freeze::sample();
        l.hardfork = HardforkStart { freezes: 172, height: 173 };
        l.coverage.unpriced = [[98; 20]].into();
        l.disabled_nodes.validators = [[93; 20]].into();
        l.disabled_nodes.ips = [[94, 95, 96, 97].into(), [94, 95, 96, 98].into()].into();
        l.l1_votes = Some(L1Votes::sample());
        l.l1_to_evm = Some(L1ToEvm::sample());
        l.bridge.r = StateR::C { i: 95, a: 96 };
        l.outcomes = Some(Outcomes::sample());
        l.rewards = staking_rewards::sample();
        let order = l.books.get_mut(&40).unwrap().find_order_mut(&[0xd; 20], 32).unwrap();
        order.builder = Some(OrderBuilder { recipient: [99; 20], fee: 100, shares: vec![([101; 20], 102)] });
        l
    }

    fn full_bridge() -> Bridge2State {
        let mut b = bridge_ledger::empty(CHAIN);
        let event = |block_number| EthEventId {
            block_number,
            t: 49,
            event_type: Node115BridgeEvent::Deposit,
            log_index: 50,
            tx_hash: [51; 32],
        };
        let vote = |power| ValidatorStake { key: [52; 32], hot_address: [52; 20], cold_address: [53; 20], power };
        let one = ValidatorSetSnapshot { epoch: 0, validators: vec![vote(1)] };
        let mut two = one.clone();
        two.validators.push(ValidatorStake { key: [54; 32], hot_address: [54; 20], ..vote(1) });
        let at = BridgeTime::new(-55, 56, 57);
        let pay = |usd| DepositVotePayload { user: [58; 20], usd };
        let members = BTreeSet::from([[55; 20]]);
        let electorate = |validators| DepositElectorate { validators, members: &members };
        let (by, member) = (DepositVoter::Validator, DepositVoter::Member([55; 20]));
        for (block, usd) in [(60, 5_000_900), (59, 90)] {
            b.vote_eth_deposit(by([52; 20]), &event(block), &pay(usd), at, electorate(&one)).unwrap();
        }
        b.eth_id_to_deposit_votes.member_fraction = 0.5;
        for (voter, usd) in [(by([52; 20]), 1), (by([54; 20]), 2), (member, 2)] {
            b.vote_eth_deposit(voter, &event(61), &pay(usd), at, electorate(&two)).unwrap();
        }
        for nonce in [1, 2, 3] {
            b.request_withdrawal([58; 20], [62; 20], 10 + nonce, nonce).unwrap();
        }
        let action = |nonce, hash| FinalizationAction {
            hash: [hash; 32],
            nonce,
            amount: 10 + nonce,
            user: [58; 20],
            destination: [62; 20],
        };
        let signer = |_: &_, _: &_| Some([52; 20]);
        b.sign_withdrawal([52; 20], [58; 20], [62; 20], 11, 1, [63; 65], &two, signer).unwrap();
        for hash in [67, 68] {
            b.vote_withdrawal_finalized([52; 20], &action(1, hash), at, &two).unwrap();
        }
        b.vote_withdrawal_finalized([52; 20], &action(3, 67), at, &one).unwrap();
        b.sign_withdrawal([52; 20], [58; 20], [62; 20], 12, 2, [64; 65], &one, signer).unwrap();
        let next = ValidatorSetSnapshot { epoch: 64, ..two.clone() }.update().unwrap();
        b.sign_validator_set_update([52; 20], &next, [65; 65], &two, Some(&next), signer).unwrap();
        b.vote_validator_set_finalized([52; 20], &next, &two, Some(&next)).unwrap();
        (b.last_pruned_deposit_block_number, b.oaw) = (58, true);
        (b.dvpd, b.eth_id_to_deposit_votes.hsc_i, b.lfd) = (0.25, 1.0, Some(at));
        b.dvs.insert([55; 20], DvsValue { nv: 69, ne: 70, ms: Some(at) });
        b.dvs.insert([56; 20], DvsValue { nv: 71, ne: 72, ms: None });
        b
    }

    /// The state before delegations were stored.
    fn without_delegations() -> Ledgers {
        Ledgers { delegations: DelegationState::default(), ..without_validators() }
    }

    /// The state before profiles of validators were stored.
    fn without_validators() -> Ledgers {
        Ledgers { validators: ValidatorLifecycleState::default(), ..without_epochs() }
    }

    /// The state before epochs were stored.
    fn without_epochs() -> Ledgers {
        Ledgers { epochs: EpochTracker::default(), ..without_trading() }
    }

    /// The state before trades were stored.
    fn without_trading() -> Ledgers {
        let mut ledgers = without_schedules();
        ledgers.perps.trading = None;
        ledgers
    }

    /// The state before scheduled cancels were stored.
    fn without_schedules() -> Ledgers {
        Ledgers { scheduled_cancels: Tracker::default(), ..without_funding() }
    }

    /// The state before samples of funding were stored.
    fn without_funding() -> Ledgers {
        let mut ledgers = without_l1_validators();
        ledgers.perps.trading.as_mut().unwrap().funding = None;
        ledgers
    }

    /// The state before the validators of the L1 were stored.
    fn without_l1_validators() -> Ledgers {
        Ledgers { l1_validators: L1Validators::default(), ..without_withdraw_fee() }
    }

    /// The state before the fee of withdrawals was stored.
    fn without_withdraw_fee() -> Ledgers {
        Ledgers { withdraw_fee: None, ..without_fee_tiers() }
    }

    /// The state before daily volumes and the fees that follow from them were stored.
    fn without_fee_tiers() -> Ledgers {
        let mut ledgers = without_sub_accounts();
        ledgers.perps.trading.as_mut().unwrap().fee_tiers = None;
        ledgers
    }

    /// The state before sub-accounts were stored.
    fn without_sub_accounts() -> Ledgers {
        Ledgers { sub_accounts: SubAccounts::default(), ..without_vaults() }
    }

    /// The state before vaults were stored.
    fn without_vaults() -> Ledgers {
        Ledgers { vaults: Vaults::default(), ..without_multi_sig() }
    }

    /// The state before multi-sig users were stored.
    fn without_multi_sig() -> Ledgers {
        Ledgers { multi_sig: MultiSigUsers::default(), ..without_quote_tokens() }
    }

    /// The state before quote_token_to_status was stored.
    fn without_quote_tokens() -> Ledgers {
        Ledgers { quote_tokens: None, ..without_bridge_statistics() }
    }

    /// The state before the start of a hardfork was stored.
    fn without_hardforks() -> Ledgers {
        Ledgers { hardfork: HardforkStart::default(), ..without_oi_caps() }
    }

    /// The state before it was stored for whom `cumLedger` is right.
    fn without_coverage() -> Ledgers {
        Ledgers { coverage: Coverage::default(), ..without_outcomes() }
    }

    /// The state before outcomes were stored.
    fn without_outcomes() -> Ledgers {
        Ledgers { outcomes: None, ..without_rewards() }
    }

    /// The state before rewards of stakers were stored.
    fn without_rewards() -> Ledgers {
        Ledgers { rewards: RewardCycle::default(), ..without_l1_to_evm() }
    }

    /// The state before the queues of the EVM were stored.
    fn without_l1_to_evm() -> Ledgers {
        Ledgers { l1_to_evm: None, ..without_prices() }
    }

    /// The state before moves of 0 cents were recorded.
    fn without_rows() -> Ledgers {
        let mut ledgers = without_halts();
        ledgers.coverage.rows = false;
        ledgers
    }

    /// The state before the weight that users bought was stored.
    fn without_reserved() -> Ledgers {
        let mut ledgers = full();
        ledgers.replay.reserved.clear();
        ledgers
    }

    /// The state before the volumes of spot trades were stored.
    fn without_spot_trades() -> Ledgers {
        Ledgers { spot_trades: SpotTrades::default(), ..without_reserved() }
    }

    /// The state before the builders of resting orders were stored.
    fn without_order_builders() -> Ledgers {
        let mut ledgers = without_spot_trades();
        ledgers.books.get_mut(&40).unwrap().find_order_mut(&[0xd; 20], 32).unwrap().builder = None;
        ledgers
    }

    /// The state before the time of the last HLP cancel was stored.
    fn without_hlp_cancel() -> Ledgers {
        let mut ledgers = without_order_builders();
        ledgers.perps.prices.last_hlp_cancel = None;
        ledgers
    }

    /// The state before the end of post-only trading was stored.
    fn without_post_only() -> Ledgers {
        let mut ledgers = without_hlp_cancel();
        ledgers.perps.prices.post_only_until = None;
        ledgers
    }

    /// The state before per-epoch validator and jailed-signer histories were stored.
    fn without_epoch_histories() -> Ledgers {
        let mut ledgers = without_post_only();
        ledgers.epochs.row_validators.clear();
        ledgers.epochs.jailed_history.clear();
        ledgers.epochs.jailed_period = 0;
        ledgers.epochs.jailed_n_keep = 0;
        ledgers
    }

    /// The state before halted markets of the main DEX were stored.
    fn without_halts() -> Ledgers {
        let mut ledgers = without_epoch_histories();
        ledgers.perps.halted.clear();
        ledgers
    }

    /// The state before votes of the L1 were stored.
    fn without_l1_votes() -> Ledgers {
        Ledgers { l1_votes: None, ..without_withdrawal_votes() }
    }

    /// The state before the times of prices were stored.
    fn without_prices() -> Ledgers {
        let mut ledgers = without_rows();
        ledgers.perps.prices = PriceLedger::default();
        ledgers
    }

    /// The state before markets at their open interest cap were stored.
    fn without_oi_caps() -> Ledgers {
        let mut ledgers = without_coverage();
        ledgers.perps.oi_caps = OiCaps::default();
        ledgers
    }

    /// The state before disabled nodes were stored.
    fn without_disabled_nodes() -> Ledgers {
        Ledgers { disabled_nodes: DisabledNodes::default(), ..without_l1_votes() }
    }

    /// The state before votes on the freeze height were stored.
    fn without_freeze() -> Ledgers {
        Ledgers { freeze: Freeze::default(), ..without_disabled_nodes() }
    }

    /// The state before votes on `withdraw3` were stored.
    fn without_withdrawal_votes() -> Ledgers {
        let mut ledgers = without_hardforks();
        ledgers.freeze.withdrawals_stopped = false;
        ledgers.bridge.r = StateR::B;
        ledgers
    }

    /// The state before the statistics of deposit votes were stored.
    fn without_bridge_statistics() -> Ledgers {
        let mut ledgers = without_freeze();
        let (bridge, empty) = (&mut ledgers.bridge, bridge_ledger::empty(CHAIN));
        (bridge.dvp, bridge.dvs, bridge.lfd) = (empty.dvp, empty.dvs, empty.lfd);
        (bridge.dvpd, bridge.eth_id_to_deposit_votes.hsc_i) = (empty.dvpd, 0.0);
        ledgers
    }

    /// The state before the leverage of accounts was stored.
    fn without_leverages() -> Ledgers {
        let mut ledgers = without_delegations();
        ledgers.perps.leverages.clear();
        ledgers
    }

    /// The state before agents were stored.
    fn without_agents() -> Ledgers {
        Ledgers { agents: Agents::new(), ..without_leverages() }
    }

    /// The state before the settings of accounts were stored.
    fn without_settings() -> Ledgers {
        Ledgers { settings: AccountSettings::default(), ..without_agents() }
    }

    /// The state before the identifiers of tokens were stored.
    fn without_token_ids() -> Ledgers {
        Ledgers { token_ids: TokenIds::new(), ..without_settings() }
    }

    /// The state before the times of `usdSend` were stored.
    fn without_usd_sends() -> Ledgers {
        Ledgers { usd_sends: BTreeMap::new(), ..without_token_ids() }
    }

    /// The state before the begin-block guard was stored.
    fn without_guard() -> Ledgers {
        Ledgers { begin_block: BucketGuard::new(0), ..without_usd_sends() }
    }

    /// The state before perpetual markets were stored.
    fn without_perps() -> Ledgers {
        Ledgers { perps: PerpLedger::default(), ..without_guard() }
    }

    /// The state before signed actions were executed.
    fn without_replay() -> Ledgers {
        Ledgers { replay: ReplayLedger::default(), ..without_perps() }
    }

    /// The state before the EVM adapter was stored.
    fn without_evm() -> Ledgers {
        Ledgers { evm: new_evm(), ..without_replay() }
    }

    /// The state before the bridge was stored.
    fn without_bridge() -> Ledgers {
        Ledgers { bridge: bridge_ledger::empty(CHAIN), ..without_evm() }
    }

    /// The state before books and TWAPs were stored.
    fn without_markets() -> Ledgers {
        Ledgers { books: Books::new(), twaps: TwapEngine::new(), bole_orders: 0, ..without_bridge() }
    }

    #[test]
    fn repeated_client_ids_and_their_tracker_survive_a_round_trip() {
        // research/work-items/RE-006-node115-cloid-tracker-restore: in #115,
        // owner A bids 100 at 49000 and 101 at 49001 with one client ID; the
        // tracker names 101. Cancelling 101 leaves 100 resting with no entry.
        let user = [0xa; 20];
        let order = |oid, px| OrderRecord {
            oid,
            user,
            side: Side::Bid,
            limit_px: Px(px),
            sz: Sz(500),
            orig_sz: Sz(500),
            reduce_only: false,
            timestamp: 25000,
            tif: Some(Tif::Gtc),
            cloid: Some([7; 16]),
            prev: None,
            next: None,
            peer_oid: None,
            parent_oid: None,
            child_oids: vec![],
            builder: None,
        };
        let placed = || {
            let rows = [order(100, 49000), order(101, 49001)];
            Book::from_open_orders(BookKind::Perp, None, rows, &mut NoopOverflowSink).unwrap()
        };
        let entry = |l: &Ledgers| l.books.get(&0).unwrap().get_order_by_cloid(&user, [7; 16]).map(|o| o.oid);
        let mut l = Ledgers { coverage: Coverage::default(), ..Ledgers::new(CHAIN) };
        *l.books.entry_or_default(0) = placed();
        assert_eq!(entry(&l), Some(101));
        // Rows are stored best bid first (101, 100), so they alone imply 100.
        let rows = l.books.get(&0).unwrap().open_orders().iter().map(|o| o.oid).collect::<Vec<_>>();
        assert_eq!(rows, vec![101, 100]);
        let bytes = l.encode();
        assert_eq!(entry(&decode(&bytes).unwrap()), Some(101));
        l.books.get_mut(&0).unwrap().cancel_order(&user, 101, &mut NoopOverflowSink).unwrap();
        assert_eq!(entry(&l), None);
        let cancelled = l.encode();
        let back = decode(&cancelled).unwrap();
        assert_eq!(back.books.get(&0).unwrap().open_orders().iter().map(|o| o.oid).collect::<Vec<_>>(), vec![100]);
        assert_eq!(entry(&back), None);
        // From the rows alone (the format before this section) both states
        // come back with entry 100.
        let rows_only = |bytes: &[u8]| {
            let book = decode(bytes).unwrap().books.get(&0).unwrap().clone();
            let rows = book.open_orders().into_iter().cloned().collect::<Vec<_>>();
            let rebuilt = Book::from_open_orders(BookKind::Perp, None, rows, &mut NoopOverflowSink).unwrap();
            rebuilt.get_order_by_cloid(&user, [7; 16]).map(|o| o.oid)
        };
        assert_eq!((rows_only(&bytes), rows_only(&cancelled)), (Some(100), Some(100)));
        // The section is the last one and ends with the entry's order ID.
        let mut forged = bytes.clone();
        assert_eq!(forged.pop(), Some(101));
        forged.push(102);
        assert_eq!(decode(&forged).err().as_deref(), Some("client ID entry names no such order"));
        // A restored entry must name a resting order of that owner and ID.
        let mut book = back.books.get(&0).unwrap().clone();
        assert!(!book.set_cloid_entry(user, [7; 16], Some(101)));
        assert!(!book.set_cloid_entry([0xb; 20], [7; 16], Some(100)));
        assert!(book.set_cloid_entry(user, [7; 16], Some(100)));
    }

    #[test]
    fn a_trigger_client_id_tracker_entry_survives_a_round_trip() {
        // A stored trigger order takes the book's client-ID entry
        // (`Book::track_cloid`) without resting in the book, so the rows
        // alone do not imply the entry and it is stored as a difference.
        let user = [0xa; 20];
        let mut l = Ledgers::new(CHAIN);
        l.triggers.insert(TriggerOrder {
            oid: 101,
            user,
            side: Side::Bid,
            limit_px: Px(49001),
            sz: Sz(500),
            reduce_only: false,
            is_position_tpsl: false,
            trigger: TriggerCondition { is_market: false, trigger_px: Px(48000), tpsl: Tpsl::Sl },
            timestamp: 25000,
            cloid: Some([7; 16]),
            peer_oid: None,
        });
        l.books.entry_or_default(0).track_cloid(user, [7; 16], 101);
        let bytes = l.encode();
        let back = decode(&bytes).unwrap();
        assert_eq!(back.books.get(&0).unwrap().cloid_entries().get(&(user, [7; 16])), Some(&101));
        assert_eq!(back.encode(), bytes);
    }

    #[test]
    fn vault_relationship_tail_is_optional_and_canonical() {
        let mut ledger = Ledgers::new(CHAIN);
        ledger.vaults = Vaults::sample();
        let legacy = ledger.encode();
        let parent = [155; 20];
        let stored = [133; 20];
        let a = [3; 20];
        let b = [9; 20];
        let restored = decode(&legacy).unwrap();
        assert_eq!(restored.vaults.get(&parent).unwrap().mode, 0);
        assert_eq!(restored.encode(), legacy);
        let row = ledger.vaults.rows.get_mut(&parent).unwrap();
        row.address = stored;
        row.mode = 2;
        row.children = [a, b].into();
        row.borrow_lend_enabled = true;
        let mut packed = ledger.encode();
        let tail = ledger.vaults.encode_relationships();
        assert!(packed.ends_with(&tail));
        assert_eq!(decode(&packed).unwrap().vaults, ledger.vaults);
        packed.truncate(packed.len() - tail.len());
        let record = |key: Address, mode: u32, children: Vec<Address>| (key, (stored, (mode, (children, true))));
        let valid = record(parent, 2, vec![a, b]);
        for bad in [
            vec![record([99; 20], 2, vec![])],
            vec![record(parent, 3, vec![])],
            vec![record(parent, 1, vec![a])],
            vec![record(parent, 2, vec![b, a])],
            vec![record(parent, 2, vec![a, a])],
            vec![valid.clone(), valid],
        ] {
            let mut invalid = packed.clone();
            put(&mut invalid, bad);
            assert!(decode(&invalid).is_err());
        }
        for size in 1..tail.len() {
            let mut truncated = packed.clone();
            truncated.extend(&tail[..size]);
            assert!(decode(&truncated).is_err(), "truncation at {size}");
        }
    }

    #[test]
    fn every_ledger_field_survives_a_round_trip() {
        let (before, bytes) = (full(), full().encode());
        let after = decode(&bytes).unwrap();
        assert_eq!(after.withdrawals, before.withdrawals);
        assert_eq!(after.spot.tokens, before.spot.tokens);
        assert_eq!(after.spot.user_states, before.spot.user_states);
        assert_eq!(format!("{:?}", after.spot), format!("{:?}", before.spot));
        assert_eq!(after.builder_approvals, before.builder_approvals);
        assert_eq!(after.collected_builder_fees, before.collected_builder_fees);
        assert_eq!(after.nonces.get(&[0xa; 20]), Some(&15));
        assert_eq!(after.nonces.len(), 2);
        assert!(after.triggers.iter().eq(before.triggers.iter()) && after.triggers.len() == 2);
        let (was, is) = (before.books.get(&40).unwrap(), after.books.get(&40).unwrap());
        let oids = |book: &Book| book.open_orders().iter().map(|o| o.oid).collect::<Vec<_>>();
        assert_eq!((oids(was), oids(is)), (vec![33, 32, 35], vec![33, 32, 35]));
        assert!(was.open_orders().into_iter().map(order_row).eq(is.open_orders().into_iter().map(order_row)));
        assert_eq!(book_row((&40, was)), book_row((&40, is)));
        assert_eq!((builder_rows(&after.books).len(), builder_rows(&after.books)), (1, builder_rows(&before.books)));
        assert_eq!((is.total_sz(), is.last_trade_px()), (Sz(72), Some(Px(37))));
        assert_eq!(is.get_order_by_cloid(&[0xd; 20], [34; 16]).unwrap().oid, 32);
        assert_eq!(after.twaps.meta, before.twaps.meta);
        assert_eq!(after.twaps.meta.len(), 1);
        assert_eq!(
            format!("{:?}", after.twaps.tracker.users[&[0xe; 20]][&41]),
            format!("{:?}", before.twaps.tracker.users[&[0xe; 20]][&41])
        );
        assert_eq!(after.twaps.tracker.queue.len(), 2);
        assert_eq!(after.bole_orders, 48);
        let b = &after.bridge;
        assert_eq!(*b, before.bridge);
        assert_eq!(after.evm, before.evm);
        assert_eq!(after.replay, before.replay);
        assert_eq!(after.perps, before.perps);
        assert_eq!(after.begin_block, before.begin_block);
        assert_eq!((&after.delegations, &after.validators), (&before.delegations, &before.validators));
        assert_eq!(after.epochs.encode(), before.epochs.encode());
        assert_eq!(after.epochs.encode_histories(), before.epochs.encode_histories());
        assert_eq!(after.rewards, before.rewards);
        assert_eq!(after.scheduled_cancels, before.scheduled_cancels);
        assert_eq!(after.l1_validators, before.l1_validators);
        assert_eq!(after.withdraw_fee, before.withdraw_fee);
        assert_eq!(after.sub_accounts, before.sub_accounts);
        assert_eq!(after.vaults, before.vaults);
        assert_eq!(after.multi_sig, before.multi_sig);
        assert_eq!(after.quote_tokens, before.quote_tokens);
        assert_eq!(after.usd_sends, before.usd_sends);
        assert_eq!(after.token_ids, before.token_ids);
        assert_eq!(after.settings, before.settings);
        assert_eq!(after.agents, before.agents);
        assert_eq!(after.coverage, before.coverage);
        assert_eq!(after.l1_to_evm, before.l1_to_evm);
        assert_eq!(after.evm.account_count(), 5);
        assert_eq!((after.evm.contract_count(), after.evm.storage_count()), (3, 1));
        // Every field holds something, or the comparison above would prove less.
        let votes = &b.eth_id_to_deposit_votes;
        assert!(votes.entries.len() == 3 && votes.member_fraction == 0.5);
        assert_eq!((b.finished_deposits_data.len(), b.dvp.len(), b.dvs.len()), (2, 2, 2));
        assert!(b.pending_withdrawals.len() == 2 && b.withdrawal_signatures.len() == 2);
        assert!(!b.withdrawal_finalized_votes.is_empty() && b.bal == 5_000_900 - 36);
        assert!(!b.finished_withdrawal_to_time.is_empty());
        assert!(!b.validator_set_signatures.is_empty());
        assert!(!b.validator_set_finalized_votes.is_empty());
    }

    #[test]
    fn only_the_canonical_bytes_decode() {
        assert!(Ledgers::new(CHAIN).encode().is_empty());
        assert!(decode(&[0; 13]).is_err());
        let bytes = full().encode();
        // Files from before a section existed are prefixes of this one. All states at once do not fit on the stack.
        let earlier = [
            without_markets as fn() -> Ledgers,
            without_bridge,
            without_evm,
            without_replay,
            without_perps,
            without_guard,
            without_usd_sends,
            without_token_ids,
            without_settings,
            without_agents,
            without_leverages,
            without_delegations,
            without_validators,
            without_epochs,
            without_trading,
            without_schedules,
            without_funding,
            without_l1_validators,
            without_withdraw_fee,
            without_fee_tiers,
            without_sub_accounts,
            without_vaults,
            without_multi_sig,
            without_quote_tokens,
            without_bridge_statistics,
            without_freeze,
            without_disabled_nodes,
            without_l1_votes,
            without_withdrawal_votes,
            without_hardforks,
            without_oi_caps,
            without_coverage,
            without_outcomes,
            without_rewards,
            without_l1_to_evm,
            without_prices,
            without_rows,
            without_halts,
            without_epoch_histories,
            without_post_only,
            without_hlp_cancel,
            without_order_builders,
            without_spot_trades,
            without_reserved,
        ]
        .map(|state| state().encode());
        assert!(earlier.iter().chain([&bytes]).is_sorted_by(|a, b| a.len() < b.len()));
        for file in &earlier {
            assert!(bytes.starts_with(file));
            assert_eq!(decode(file).unwrap().encode(), *file);
            for zeros in [1, 4, 20] {
                assert!(decode(&[&file[..], &vec![0; zeros]].concat()).is_err());
            }
        }
        let whole = |end| earlier.iter().any(|file| file.len() == end);
        for end in (1..bytes.len()).filter(|&end| !whole(end)) {
            assert!(decode(&bytes[..end]).is_err(), "prefix {end}");
        }
        assert!(decode(&[&bytes[..], &[0]].concat()).is_err());
    }
}

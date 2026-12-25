//! Signed spotDeploy arms 4, 9, 14 and 15 of #115, 0x2948700. See RE-007-i3920-spot-collateral.
//! The caller has resolved the signer and admitted the nonce. The quote maps
//! are shared with spotSend and the DEX registration path.

use std::collections::{BTreeMap, BTreeSet};

use action_dispatch::accounts::builder_fee;
use action_dispatch::gossip_bid::Slot;
use action_dispatch::selection::DispatchError;
use action_dispatch::set_referrer::Moment;
use action_wire::Address;
use action_wire::user::nested::{NestedAction, SpotDeploy};
use chrono::Datelike;
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use evm::precompiles::SpotBook;
use exchange::assets::{SpotPairMeta, Token};
use exchange::clock::ExchangeTime;
use exchange::stake_requirement::{
    Chain, SpotQuoteTokenStakeEntry, SpotStakeToken, StakeRequirement, spot_quote_stake_entries,
};
use global_constants::ChainName;
use node115_assets::NoopOverflowSink;
use node115_orderbook::{Book, BookKind, Books};
use node115_staking::SnapshotStore;

use crate::block_actions::native_token;
use crate::l1_validators::L1Validators;
use crate::ledgers::{put, take};
use crate::quote_tokens::{
    ArmRefusal, EnableArmInputs, QuoteRefusal, QuoteRow, QuoteTokenState, ReserveAccumulator, TAG_ARM_FLAG_UNSET,
    TAG_NOT_ELIGIBLE, TAG_TEXT,
};
use crate::spot_deploy::{DeployGate, DeployRefusal, TAG_NO_TOKEN};
use crate::spot_pairs::{PairBook, PairRefusal, PairToken, Registrant, SpotPair, SpotPairs};
#[cfg(test)]
use crate::sub_accounts::moment;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Request {
    Register(usize, usize),
    FeeShare(usize, String),
    Enable(usize),
    Disable(usize),
}

impl Request {
    pub(crate) fn decode(action: &[u8]) -> Option<Self> {
        match NestedAction::decode(action)? {
            NestedAction::SpotDeploy(SpotDeploy::RegisterSpot { tokens: (base, quote) }) => {
                Some(Self::Register(base.try_into().ok()?, quote.try_into().ok()?))
            }
            NestedAction::SpotDeploy(SpotDeploy::SetDeployerTradingFeeShare { token, share }) => {
                Some(Self::FeeShare(token.try_into().ok()?, share.into()))
            }
            NestedAction::SpotDeploy(SpotDeploy::EnableQuoteToken { token }) => {
                Some(Self::Enable(token.try_into().ok()?))
            }
            NestedAction::SpotDeploy(SpotDeploy::DisableQuoteToken { token }) => {
                Some(Self::Disable(token.try_into().ok()?))
            }
            _ => None,
        }
    }
}

/// The pair state not present in SpotClearinghouse. PairBook holds the
/// registration price. Orders and subsequent trades live in Ledgers::books.
#[derive(Clone, Debug, Default)]
pub struct SpotMarketInputs {
    pub switched_off: bool,
    pub outcome_fixed: BTreeSet<usize>,
    pub outcome_links: BTreeMap<usize, usize>,
    pub pairs: SpotPairs,
    pub reserves: BTreeMap<u64, ReserveAccumulator>,
    /// Token row `+0x10`: the frozen users of each token that has the freeze privilege.
    pub frozen: BTreeMap<usize, BTreeSet<Address>>,
}

type Entry = SpotQuoteTokenStakeEntry<ExchangeTime>;

// 0x36c8430 uses the selected L1 snapshot, not the current staking delegates.
// A missing selected epoch in a known store is a miss. An absent store is unknown.
pub(crate) fn selected(validators: &L1Validators) -> Result<SnapshotStore, String> {
    let store = validators.store.as_ref().ok_or("spotDeploy needs the L1 validator store")?;
    let mut selected = SnapshotStore::new(store.selected_epoch);
    if let Some(snapshot) = validators.epoch() {
        selected.insert_snapshot(snapshot);
    }
    Ok(selected)
}

impl SpotMarketInputs {
    pub(crate) fn check_rows(&self, spot: &SpotClearinghouse) -> Result<(), String> {
        if self.pairs.tokens.len() != spot.tokens.len() {
            return Err("spotDeploy token metadata disagrees with the spot ledger".into());
        }
        if self.pairs.books.len() != self.pairs.pairs.len()
            || self.pairs.books.iter().enumerate().any(|(i, book)| book.spot != i)
        {
            return Err("spotDeploy needs one book per pair, in pair order".into());
        }
        let mut listed = vec![false; self.pairs.pairs.len()];
        for (token, row) in self.pairs.tokens.iter().enumerate() {
            for &index in &row.listed {
                if self.pairs.pairs.get(index).is_none_or(|p| p.base != token) || listed[index] {
                    return Err("spotDeploy has an inconsistent pair listing".into());
                }
                listed[index] = true;
            }
        }
        if listed.contains(&false) {
            return Err("spotDeploy pair missing from its base token".into());
        }
        if self.frozen.keys().any(|&token| token >= spot.tokens.len()) {
            return Err("spotDeploy freeze set of an unknown token".into());
        }
        for pair in &self.pairs.pairs {
            if pair.base >= spot.tokens.len() || pair.quote >= spot.tokens.len() {
                return Err("spotDeploy pair names an unknown token".into());
            }
        }
        Ok(())
    }

    /// The checks of `0x2948700`, with the resolved account and the outcome records for the
    /// action's own token or, for registerSpot, both tokens.
    pub(crate) fn gate(
        &self,
        signer: Address,
        (class, class_4_open, other_classes_open): (u8, bool, bool),
        tokens: [usize; 2],
    ) -> DeployGate {
        DeployGate {
            switched_off: self.switched_off,
            class_4_open,
            other_classes_open,
            classes: [(signer, class)].into(),
            outcome_fixed: tokens.into_iter().filter(|id| self.outcome_fixed.contains(id)).collect(),
            outcome_links: tokens
                .into_iter()
                .filter_map(|id| self.outcome_links.get(&id).map(|&link| (id, link)))
                .collect(),
        }
    }

    /// The same quote selection feeds the one-token limit (0x2c52ee8) and
    /// stake arm 1 (0x2c58e0f). The timestamp at +0x358 is the first enable
    /// time. Disabling does not refresh it.
    fn stake_map(
        &self,
        signer: Address,
        chain: ChainName,
        spot: &SpotClearinghouse,
        validators: &SnapshotStore,
        quotes: &QuoteTokenState,
    ) -> Result<BTreeMap<Token, Entry>, String> {
        let chain = match chain {
            ChainName::Local => Chain::Local,
            ChainName::Sandbox => Chain::Sandbox,
            ChainName::Testnet => Chain::Testnet,
            ChainName::Mainnet => Chain::Mainnet,
        };
        let universe: Vec<_> = self
            .pairs
            .pairs
            .iter()
            .map(|pair| SpotPairMeta { base: Token(pair.base as u64), quote: Token(pair.quote as u64) })
            .collect();
        let tokens: Vec<_> = spot
            .tokens
            .iter()
            .zip(&self.pairs.tokens)
            .enumerate()
            .map(|(id, (spec, token))| SpotStakeToken {
                name: &spec.name,
                deployer: token.deployer,
                disabled: quotes.status.get(&id).map(|&status| status != 0),
                disabled_at_secs: quotes.first_enabled.get(&id).copied(),
            })
            .collect();
        let rows = spot_quote_stake_entries(chain, signer, &universe, &tokens, validators)
            .map_err(|error| format!("spotDeploy quote selection: {error:?}"))?;
        rows.into_iter()
            .map(|(id, row)| {
                let time = match (row.is_disabled, row.disabled_at_secs) {
                    (true, Some(bytes)) => {
                        let words = bytes.as_chunks::<4>().0;
                        let words = std::array::from_fn(|i| u32::from_le_bytes(words[i]));
                        Some(ExchangeTime::from_words(words).ok_or("invalid quote token cooldown time")?)
                    }
                    _ => None,
                };
                Ok((id, Entry { is_disabled: row.is_disabled, disabled_at_secs: time }))
            })
            .collect()
    }

    pub(crate) fn stake_entries(
        &self,
        signer: Address,
        chain: ChainName,
        spot: &SpotClearinghouse,
        validators: &L1Validators,
        quote_tokens: &QuoteTokenState,
    ) -> Result<Vec<Entry>, String> {
        self.check_rows(spot)?;
        Ok(self.stake_map(signer, chain, spot, &selected(validators)?, quote_tokens)?.into_values().collect())
    }

    /// 0x2c536f0 iterates all quoted pairs. It removes their reserves, sweeps
    /// each book, processes spot TWAPs, then consumes deferred events. With
    /// no orders or TWAPs this still clears the book's owner records.
    pub(crate) fn disable(
        &mut self,
        token: usize,
        quotes: &mut QuoteTokenState,
        books: &mut Books<u32>,
        has_twaps: bool,
    ) -> Result<Result<(), u16>, String> {
        let pair_quotes: Vec<_> = self.pairs.pairs.iter().map(|p| p.quote).collect();
        let mut next = quotes.clone();
        let affected = match next.disable(token, &pair_quotes) {
            Ok(affected) => affected,
            Err(refusal) => return Ok(Err(quote_tag(refusal))),
        };
        for &index in &affected {
            let base = self.pairs.pairs[index].base;
            if self.outcome_links.contains_key(&base) || self.outcome_fixed.contains(&base) {
                return Err("disableQuoteToken for an outcome book is not implemented".into());
            }
            if has_twaps {
                return Err("disableQuoteToken cannot resolve the pair of a stored TWAP".into());
            }
            if book(books, index)?.is_some_and(|b| b.total_open_orders() != 0 || !b.cloid_entries().is_empty()) {
                return Err("disableQuoteToken cancellation of resting spot orders is not implemented".into());
            }
        }
        for index in affected {
            self.reserves.remove(&(index as u64));
            // 0x23e87d9 selects removal of even an empty user entry at
            // 0x23e3ac8. A live book keeps its last price and settings.
            if let Some(live) = books.get_mut(&(10_000 + index as u32)) {
                let mut cleared =
                    Book::from_open_orders(BookKind::Spot, live.last_trade_px(), [], &mut NoopOverflowSink)
                        .expect("no orders to insert");
                cleared.set_open_interest_cap(live.open_interest_cap(), live.open_interest());
                *live = cleared;
            }
        }
        *quotes = next;
        Ok(Ok(()))
    }
}

// 0x46aae30: ordinary spot assets use pair + 10_000.
pub(crate) fn book(books: &Books<u32>, index: usize) -> Result<Option<&Book>, String> {
    if index >= 100_000 {
        return Err("spot pair outside ordinary asset range".into());
    }
    let live = books.get(&(10_000 + index as u32));
    if live.is_some_and(|book| book.kind() != BookKind::Spot) {
        return Err("spot pair has a non-spot book".into());
    }
    Ok(live)
}

fn quote_tag(refusal: QuoteRefusal) -> u16 {
    match refusal {
        QuoteRefusal::NotEligible => TAG_NOT_ELIGIBLE,
        QuoteRefusal::Text(_) => TAG_TEXT,
    }
}

fn pair_tag(refusal: PairRefusal) -> u16 {
    match refusal {
        PairRefusal::NoToken(_) => TAG_NO_TOKEN,
        PairRefusal::Tag(tag) => tag,
        PairRefusal::Text(_) => TAG_TEXT,
    }
}

pub(crate) fn deploy_tag(refusal: DeployRefusal) -> u16 {
    match refusal {
        DeployRefusal::Tag(tag) | DeployRefusal::Index(tag, _) | DeployRefusal::Text(tag, _) => tag,
        DeployRefusal::Pair(refusal) => pair_tag(refusal),
    }
}

pub(crate) fn registration_time(now: ExchangeTime) -> Result<Moment, String> {
    let [date, seconds, nanos] = now.words();
    let day = chrono::NaiveDate::from_yo_opt((date as i32) >> 13, (date >> 4) & 511)
        .ok_or("spotDeploy date outside calendar range")?;
    Moment::new(day.num_days_from_ce(), seconds, nanos).ok_or_else(|| "spotDeploy time outside calendar range".into())
}

// 0x2948a66, 0x421e240 and 0x2c58880. The legacy rule is specific to
// Mainnet token IDs 0..=195. It permits setting an unset share, but a
// reduction from a nonzero share must leave a nonzero balance.
pub(crate) fn set_fee_share(
    chain: ChainName,
    token: usize,
    row: &mut PairToken,
    text: &str,
) -> Result<Result<(), u16>, String> {
    if text.len() > 100 {
        return Ok(Err(0x158));
    }
    let share = match builder_fee(text) {
        Ok(value) => value,
        Err(DispatchError::Rejected(tag)) => return Ok(Err(tag)),
        Err(error) => return Err(format!("spotDeploy fee share: {error:?}")),
    };
    let old = row.deployer_trading_fee_share;
    let legacy = chain == ChainName::Mainnet && token <= 195;
    let allowed = if legacy && old == 0 { true } else { share < old && (!legacy || share != 0) };
    if share > 100_000 || !allowed {
        return Ok(Err(TAG_TEXT));
    }
    row.deployer_trading_fee_share = share;
    Ok(Ok(()))
}

/// A concrete rejection preserves the target's error tag. An outer error
/// declines the block, including any cancellation that needs more state.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply(
    request: Request,
    signer: Address,
    chain: ChainName,
    now: ExchangeTime,
    spot: &mut SpotClearinghouse,
    validators: &L1Validators,
    market: Option<&mut SpotMarketInputs>,
    quote_tokens: Option<&mut QuoteTokenState>,
    (books, has_twaps): (&mut Books<u32>, bool),
    class: (u8, bool, bool),
    stake: impl FnOnce(Option<StakeRequirement>, &[Entry]) -> Result<u16, String>,
) -> Result<Result<(), u16>, String> {
    let market = market.ok_or("spotDeploy market inputs are not known")?;
    let tokens = match request {
        Request::Register(base, quote) => [base, quote],
        Request::FeeShare(id, _) | Request::Enable(id) | Request::Disable(id) => [id, id],
    };
    let validators = selected(validators)?;
    let by = Registrant { sender: signer, validator: validators.is_active_validator(&signer).is_ok() };
    let gate = market.gate(signer, class, tokens);
    market.check_rows(spot)?;
    let action = match request {
        Request::Register(base, quote) => {
            // 0x29489ef calls the pair guard. A successful listing appends
            // a book at price 1. Only enableQuoteToken seeds a reserve.
            let result = gate.register_spot(
                &mut market.pairs,
                spot,
                quote_tokens.ok_or("quote_token_to_status is not known")?,
                by,
                (base as u64, quote as u64),
                registration_time(now)?,
            )?;
            return Ok(result.map(|_| ()).map_err(deploy_tag));
        }
        Request::FeeShare(id, ref share) => {
            SpotDeploy::SetDeployerTradingFeeShare { token: id as u64, share }
        }
        Request::Enable(id) => SpotDeploy::EnableQuoteToken { token: id as u64 },
        Request::Disable(id) => SpotDeploy::DisableQuoteToken { token: id as u64 },
    };
    let token = tokens[0];
    if let Err(refusal) = gate.admit(&market.pairs, by, &action)? {
        return Ok(Err(deploy_tag(refusal)));
    }
    if let Request::FeeShare(_, text) = request {
        // 0x2948a4f reads the token before parsing the percentage. The
        // deployer and outcome checks above also use the subject at +0x20.
        let Some(row) = market.pairs.tokens.get_mut(token) else {
            return Ok(Err(TAG_NO_TOKEN));
        };
        return set_fee_share(chain, token, row, &text);
    }
    let quotes = quote_tokens.ok_or("quote_token_to_status is not known")?;
    if matches!(request, Request::Disable(_)) {
        return market.disable(token, quotes, books, has_twaps);
    }
    let Some(native) = native_token(spot) else {
        return Ok(Err(TAG_ARM_FLAG_UNSET));
    };
    if spot.tokens[native + 1..].iter().any(|token| token.name == "HYPE") {
        return Err("spotDeploy has duplicate native tokens".into());
    }
    let registered = registration_time(now)?;
    let entries = market.stake_map(signer, chain, spot, &validators, quotes)?;
    let sender_quote_tokens = entries.keys().map(|id| id.0 as usize).collect();
    let rows: Vec<_> = market
        .pairs
        .tokens
        .iter()
        .zip(&spot.tokens)
        .map(|(row, spec)| QuoteRow {
            sz_decimals: spec.sz_decimals,
            wei_decimals: spec.wei_decimals,
            linked_spots: &row.listed,
            deployer_trading_fee_share: row.deployer_trading_fee_share,
        })
        .collect();
    let spot_quotes: Vec<_> = market.pairs.pairs.iter().map(|p| p.quote).collect();
    // 0x3c11570 falls back to 0x38d2790 for an ordinary base token.
    // The quote base already passed 0x2c57b00. An indexed native token
    // would also require the opposite book.
    if market.outcome_links.contains_key(&native) && !market.outcome_fixed.contains(&native) {
        return Err("spotDeploy needs the indexed native price".into());
    }
    let mut sides = Vec::with_capacity(market.pairs.books.len());
    let mut prices = Vec::with_capacity(market.pairs.books.len());
    for pair in &market.pairs.books {
        let live = book(books, pair.spot)?;
        let (bid, ask) = live.map_or((None, None), |b| b.bbo());
        let bid = bid.map_or(0, |p| p.raw());
        let ask = ask.map_or(0, |p| p.raw());
        let last_price = live.and_then(|b| b.last_trade_px()).map_or(pair.px, |p| p.raw());
        sides.push((bid, ask));
        prices.push(SpotBook { first_levels: [-(bid as i64), ask as i64], last_price }.fallback_price());
    }
    let input = EnableArmInputs {
        flag: true,
        rows: &rows,
        spot_quotes: &spot_quotes,
        sender_quote_tokens: &sender_quote_tokens,
        books: &sides,
        time: now.words().map(u32::to_le_bytes).as_flattened().try_into().unwrap(),
    };
    // The signed caller clears the override (0x294899f). The existing
    // helper accepts only a tag. On unavailable stake data, stop it before
    // the write and propagate the outer error, never a synthetic refusal.
    let mut unavailable = None;
    let check = |additional| {
        let rows: Vec<_> = entries.into_values().collect();
        stake(additional, &rows).unwrap_or_else(|reason| {
            unavailable = Some(reason);
            u16::MAX
        })
    };
    let answer = quotes.enable_arm(token, &input, false, check, |i| prices[i])?;
    if let Some(reason) = unavailable {
        return Err(reason);
    }
    if let Err(refusal) = answer {
        return Ok(Err(match refusal {
            ArmRefusal::Quote(refusal) => quote_tag(refusal),
            ArmRefusal::Tag(tag) => tag,
        }));
    }
    // 0x2c5315d follows the quote-map write. Registration refusal does
    // not undo that write. A newly listed pair starts with an empty book.
    let result =
        market.pairs.list_native_pair(spot, quotes, native, token, &mut market.reserves, registered, |i| prices[i])?;
    Ok(result.map(|_| ()).map_err(pair_tag))
}

// Local trailing ledger section. Preserve floating-point bits and registered
// times exactly. Ledgers::decode verifies canonical ordering by re-encoding.
type PairRow = (usize, usize, (i32, u32, u32));
type TokenRow = (Vec<usize>, Option<Address>, u64);
type ReserveRow = ([u64; 4], Option<[u8; 12]>, [u64; 3]);
type AuctionRow = (Option<u64>, [u64; 4], (usize, Option<[u8; 4]>));

impl SpotMarketInputs {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, (self.switched_off, &self.outcome_fixed, &self.outcome_links));
        let pairs = self.pairs.pairs.iter().map(|p| (p.base, p.quote, p.registered.parts()));
        let tokens = self.pairs.tokens.iter().map(|t| (&t.listed, t.deployer, t.deployer_trading_fee_share));
        let books = self.pairs.books.iter().map(|b| (b.spot, b.px));
        put(&mut out, pairs.collect::<Vec<_>>());
        put(&mut out, tokens.collect::<Vec<_>>());
        put(&mut out, books.collect::<Vec<_>>());
        let auction = self.pairs.deploy_auction.as_ref().map(|a| {
            (a.paid, [a.bucket_millis, a.bucket_id, a.start_price, a.floor], (a.token, a.ip.map(|ip| ip.octets())))
        });
        put(&mut out, auction);
        let values = self.reserves.iter().map(|(&id, r)| {
            let head = [r.word_00, r.word_08, r.value_10.to_bits(), r.word_18];
            let tail = [r.spot_30, r.quantity_38, r.value_40.to_bits()];
            (id, (head, r.time_20, tail))
        });
        put(&mut out, values.collect::<BTreeMap<_, _>>());
        out
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let (switched_off, outcome_fixed, outcome_links) = take(input)?;
        let mut pairs = SpotPairs::default();
        for (base, quote, (day, sec, ns)) in take::<Vec<PairRow>>(input)? {
            let registered = Moment::new(day, sec, ns).ok_or("invalid spot registration time")?;
            pairs.pairs.push(SpotPair { base, quote, registered });
        }
        for (listed, deployer, deployer_trading_fee_share) in take::<Vec<TokenRow>>(input)? {
            pairs.tokens.push(PairToken { listed, deployer, deployer_trading_fee_share });
        }
        for (spot, px) in take::<Vec<(usize, u64)>>(input)? {
            pairs.books.push(PairBook { spot, px });
        }
        pairs.deploy_auction = take::<Option<AuctionRow>>(input)?.map(
            |(paid, [bucket_millis, bucket_id, start_price, floor], (token, ip))| Slot {
                paid,
                bucket_millis,
                bucket_id,
                start_price,
                floor,
                token,
                ip: ip.map(Into::into),
            },
        );
        let mut reserves = BTreeMap::new();
        for (id, (head, time_20, tail)) in take::<BTreeMap<u64, ReserveRow>>(input)? {
            let [word_00, word_08, x, word_18] = head;
            let [spot_30, quantity_38, y] = tail;
            reserves.insert(
                id,
                ReserveAccumulator {
                    word_00,
                    word_08,
                    value_10: f64::from_bits(x),
                    word_18,
                    time_20,
                    spot_30,
                    quantity_38,
                    value_40: f64::from_bits(y),
                },
            );
        }
        // `Deployment` stores the freeze sets behind the DEXes.
        Ok(Self { switched_off, outcome_fixed, outcome_links, pairs, reserves, frozen: BTreeMap::new() })
    }
}

#[cfg(test)]
pub(crate) fn sample(signer: Address) -> (SpotClearinghouse, SpotMarketInputs, QuoteTokenState, Books<u32>) {
    use clearinghouse::spot_clearinghouse::SpotTokenSpec;
    use node115_assets::{Px, Side, Sz};
    use node115_orderbook::OrderRecord;
    use node115_orderbook::tif_name_codec::Tif;

    let mut spot = SpotClearinghouse::default();
    for name in ["USDC", "AQ", "HYPE"] {
        spot.tokens.push(SpotTokenSpec { name: name.into(), sz_decimals: 2, wei_decimals: 8 });
    }
    spot.user_states.entry(signer).or_default();
    let mut market = SpotMarketInputs::default();
    let pairs = &mut market.pairs;
    pairs.tokens.push(PairToken::default());
    for (index, px) in [1_000_000, 123_456_789].into_iter().enumerate() {
        pairs.tokens.push(PairToken {
            listed: vec![index],
            deployer: (index == 0).then_some(signer),
            deployer_trading_fee_share: 0,
        });
        pairs.pairs.push(SpotPair { base: index + 1, quote: 0, registered: moment(0).unwrap() });
        pairs.books.push(PairBook { spot: index, px });
    }
    market.reserves.insert(
        1,
        ReserveAccumulator {
            word_00: 1,
            word_08: 2,
            value_10: 3.,
            word_18: 4,
            time_20: None,
            spot_30: 1,
            quantity_38: 123_456_789,
            value_40: 0.25,
        },
    );
    let mut quotes = QuoteTokenState::default();
    quotes.status.insert(0, 0);
    let mut books = Books::new();
    let order = |oid, side, px| OrderRecord {
        oid,
        user: signer,
        side,
        limit_px: Px(px),
        sz: Sz(10),
        orig_sz: Sz(10),
        reduce_only: false,
        timestamp: 0,
        tif: Some(Tif::Gtc),
        cloid: None,
        prev: None,
        next: None,
        peer_oid: None,
        parent_oid: None,
        child_oids: vec![],
        builder: None,
    };
    let orders = [order(1, Side::Bid, 999_999), order(2, Side::Ask, 1_000_001)];
    *books.entry_or_default(10_000) =
        Book::from_open_orders(BookKind::Spot, Some(Px(1_000_000)), orders, &mut NoopOverflowSink).unwrap();
    (spot, market, quotes, books)
}

#[cfg(test)]
mod tests {
    use super::*;
    use exchange::stake_requirement::{
        StakeCheckOutcome, UserStakeSnapshot, check_stake_requirement, count_spot_quote_token_units,
    };
    use node115_daycount_date::node115_date_from_ce_days;

    const OWNER: Address = [11; 20];
    const UNIT: u64 = 20_000_000_000_000;
    const WIRE: &str = include_str!("../../../research/work-items/RE-005-node115-spot-deploy/actions.tsv");

    fn now() -> ExchangeTime {
        ExchangeTime::from_words([node115_date_from_ce_days(739_252), 8, 9_000_007]).unwrap()
    }

    fn wire(arm: usize, case: usize) -> Request {
        let prefix = format!("{arm}\t{case}\t");
        let row = WIRE.lines().find(|line| line.starts_with(&prefix)).unwrap();
        let hex = row.split('\t').nth(3).unwrap();
        let bytes: Vec<_> =
            (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        Request::decode(&bytes).unwrap()
    }

    // Both forms of the 192 #115 records. Four arms select 48 rows per encoding.
    #[test]
    fn wire_dispatch_selects_pair_fee_share_and_both_quote_arms() {
        let mut count = 0;
        for line in WIRE.lines().skip(1) {
            let fields: Vec<_> = line.split('\t').collect();
            for hex in &fields[2..4] {
                let mut bytes: Vec<_> =
                    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
                match (fields[0], Request::decode(&bytes)) {
                    ("4", Some(Request::Register(..)))
                    | ("9", Some(Request::FeeShare(..)))
                    | ("14", Some(Request::Enable(_)))
                    | ("15", Some(Request::Disable(_))) => count += 1,
                    (_, None) => assert!(!matches!(fields[0], "4" | "9" | "14" | "15")),
                    bad => panic!("{bad:?}"),
                }
                bytes.push(0);
                assert_eq!(Request::decode(&bytes), None);
            }
        }
        assert_eq!(count, 96);
        assert_eq!(wire(4, 0), Request::Register(0, usize::MAX));
        assert_eq!(wire(4, 11), Request::Register(usize::MAX, 0));
        assert_eq!(wire(14, 11), Request::Enable(usize::MAX));
        assert_eq!(wire(15, 10), Request::Disable(1 << 63));
    }

    struct State {
        spot: SpotClearinghouse,
        market: SpotMarketInputs,
        quotes: QuoteTokenState,
        books: Books<u32>,
        validators: L1Validators,
        balance: u64,
        twaps: bool,
    }

    impl State {
        fn new() -> Self {
            let (spot, market, quotes, books) = sample(OWNER);
            Self { spot, market, quotes, books, validators: L1Validators::sample(), balance: UNIT, twaps: false }
        }

        fn run(&mut self, action: Request, who: Address, class: (u8, bool, bool)) -> Result<Result<(), u16>, String> {
            let check = |additional, current: &[Entry]| {
                let snapshot = UserStakeSnapshot {
                    user: who,
                    now_secs: now(),
                    account_disallowed_for_deploy: false,
                    account_and_sub_account_values: vec![0],
                    perp_dexs: vec![],
                    spot_quote_tokens: current.to_vec(),
                    in_special_user_set: false,
                    is_active_outcome_deployer: false,
                    active_stake: Some(self.balance),
                };
                match check_stake_requirement(Chain::Mainnet, &snapshot, additional) {
                    StakeCheckOutcome::Ok { tag, .. } | StakeCheckOutcome::Rejected { tag, .. } => Ok(tag),
                }
            };
            apply(
                action,
                who,
                ChainName::Mainnet,
                now(),
                &mut self.spot,
                &self.validators,
                Some(&mut self.market),
                Some(&mut self.quotes),
                (&mut self.books, self.twaps),
                class,
                check,
            )
        }

        fn new_base(&mut self) {
            let mut extra = self.spot.tokens[1].clone();
            extra.name = "B".into();
            self.spot.tokens.push(extra);
            self.market.pairs.tokens.push(PairToken { deployer: Some(OWNER), ..Default::default() });
        }

        fn arm(&mut self, arm: usize) -> Result<Result<(), u16>, String> {
            self.run(wire(arm, 1), OWNER, (0, false, false))
        }
    }

    #[test]
    fn share_bounds_and_legacy_mainnet_cutoff_use_the_previous_value() {
        use ChainName::{Local, Mainnet, Sandbox, Testnet};
        for (chain, id, legacy) in [
            (Mainnet, 0, true), (Mainnet, 195, true), (Mainnet, 196, false),
            (Testnet, 195, false), (Local, 0, false), (Sandbox, 0, false),
        ] {
            let mut row = PairToken::default();
            for (text, tag) in [("0", 0x13b), ("-1%", 0x13b), ("0.0001%", 0x13b), ("100.001%", 0xee)] {
                assert_eq!(set_fee_share(chain, id, &mut row, text), Ok(Err(tag)));
            }
            assert_eq!(set_fee_share(chain, id, &mut row, &"0".repeat(101)), Ok(Err(0x158)));
            assert_eq!(set_fee_share(chain, id, &mut row, &"0".repeat(100)), Ok(Err(0x13b)));
            assert_eq!(row.deployer_trading_fee_share, 0);
            let zero = if legacy { Ok(()) } else { Err(0xee) };
            assert_eq!(set_fee_share(chain, id, &mut row, "0%"), Ok(zero));
            assert_eq!(set_fee_share(chain, id, &mut row, "100%"), Ok(zero));
            if !legacy {
                assert_eq!(row.deployer_trading_fee_share, 0);
                row.deployer_trading_fee_share = 100_000;
            }
            assert_eq!(row.deployer_trading_fee_share, 100_000);
            assert_eq!(set_fee_share(chain, id, &mut row, "100%"), Ok(Err(0xee)));
            assert_eq!(set_fee_share(chain, id, &mut row, "0.001%"), Ok(Ok(())));
            assert_eq!(set_fee_share(chain, id, &mut row, "0.002%"), Ok(Err(0xee)));
            assert_eq!(row.deployer_trading_fee_share, 1);
            let reset = if legacy { Err(0xee) } else { Ok(()) };
            assert_eq!(set_fee_share(chain, id, &mut row, "0%"), Ok(reset));
            assert_eq!(row.deployer_trading_fee_share, u64::from(legacy));
        }
    }

    #[test]
    fn authority_precedes_class_then_outcome_then_stake() {
        let mut s = State::new();
        s.balance = 0;
        s.market.outcome_links.insert(1, 22);
        for arm in [14, 15] {
            let action = wire(arm, 1);
            let closed = (4, false, true);
            s.market.switched_off = true;
            assert_eq!(s.run(wire(arm, 11), OWNER, closed), Ok(Err(0x108)));
            s.market.switched_off = false;
            assert_eq!(s.run(wire(arm, 11), OWNER, closed), Ok(Err(0xfa)));
            assert_eq!(s.run(action.clone(), [12; 20], closed), Ok(Err(0xef)));
            assert_eq!(s.run(action.clone(), OWNER, closed), Ok(Err(0x185)));
            assert_eq!(s.run(action.clone(), OWNER, (3, true, false)), Ok(Err(0x185)));
            assert_eq!(s.run(action.clone(), OWNER, (3, false, true)), Ok(Err(0x191)));
            assert_eq!(s.run(action.clone(), OWNER, (4, true, false)), Ok(Err(0x191)));
            assert_eq!(s.run(action, OWNER, (2, false, false)), Ok(Err(0x191)));
        }
        s.market.outcome_links.clear();
        s.market.pairs.tokens[1].deployer = None;
        // 183 signs for the selected epoch. 186 signs for a different one.
        for who in [[183; 20], [0; 20], [186; 20]] {
            let tag = if who == [186; 20] { 0xef } else { 0x11a };
            assert_eq!(s.run(wire(14, 1), who, (0, false, false)), Ok(Err(tag)));
        }
        assert_eq!(s.quotes.status, [(0, 0)].into());
        assert!(s.quotes.first_enabled.is_empty());
    }

    #[test]
    fn enable_registers_a_native_pair_and_disable_preserves_its_cooldown_anchor() {
        let mut s = State::new();
        s.balance -= 1;
        assert_eq!(s.arm(14), Ok(Err(0x11a)));
        assert!(!s.quotes.status.contains_key(&1));
        s.balance += 1;
        assert_eq!(s.arm(14), Ok(Ok(())));
        assert_eq!(s.quotes.status[&1], 0);
        let first = s.quotes.first_enabled[&1];
        assert_eq!(first, now().words().map(u32::to_le_bytes).as_flattened());
        assert_eq!(s.market.pairs.tokens[2].listed, [1, 2]);
        let p = s.market.pairs.pairs[2];
        assert_eq!((p.base, p.quote, p.registered), (2, 1, Moment::new(739_252, 8, 9_000_007).unwrap()));
        assert_eq!(s.market.pairs.books[2], PairBook { spot: 2, px: 123_456_789 });
        let r = &s.market.reserves[&2];
        assert_eq!((r.spot_30, r.quantity_38, r.value_10, r.value_40), (2, 123_456_700, 10., 0.25));
        // Exactly one existing unit and no additional unit on re-enable.
        assert_eq!(s.arm(14), Ok(Ok(())));
        assert_eq!(s.market.pairs.pairs.len(), 3);
        assert_eq!(s.arm(15), Ok(Ok(())));
        assert_eq!(s.quotes.status[&1], 1);
        assert_eq!(s.quotes.first_enabled[&1], first);
        assert!(s.market.reserves.contains_key(&1));
        assert!(!s.market.reserves.contains_key(&2));
        let entries = s.market.stake_entries(OWNER, ChainName::Mainnet, &s.spot, &s.validators, &s.quotes).unwrap();
        assert_eq!(entries, [Entry { is_disabled: true, disabled_at_secs: Some(now()) }]);
        let edge = now().cooldown_deadline();
        assert_eq!(count_spot_quote_token_units(edge, &entries), 1);
        assert_eq!(count_spot_quote_token_units(edge.deadline(std::time::Duration::from_nanos(1)), &entries), 0);
        assert_eq!(s.arm(15), Ok(Err(0xee)));
        assert_eq!(s.arm(14), Ok(Err(0xee)));
        assert_eq!(s.quotes.status[&1], 1);
    }

    #[test]
    fn first_pair_requires_its_deployer_after_class_and_both_token_checks() {
        let mut s = State::new();
        s.new_base();
        let open = (0, false, false);
        let closed = (4, false, false);
        let request = Request::Register(3, 0);
        let foreign = [12; 20];
        let orig = (s.market.encode(), s.quotes.clone());
        assert_eq!(s.run(wire(4, 0), foreign, closed), Ok(Err(0x185)));
        assert_eq!(s.run(wire(4, 0), foreign, open), Ok(Err(0xfa)));
        assert_eq!(s.run(wire(4, 11), OWNER, open), Ok(Err(0xfa)));
        assert_eq!(s.run(Request::Register(0, 1), OWNER, open), Ok(Err(0xee)));
        s.market.outcome_fixed.insert(3);
        assert_eq!(s.run(request.clone(), foreign, open), Ok(Err(0x191)));
        s.market.outcome_fixed.clear();
        s.market.outcome_links.insert(0, 22);
        assert_eq!(s.run(request.clone(), OWNER, open), Ok(Err(0x191)));
        s.market.outcome_links.clear();
        assert_eq!(s.run(request.clone(), foreign, open), Ok(Err(0xef)));
        assert_eq!(s.run(Request::Register(3, 1), OWNER, open), Ok(Err(0xee)));
        s.quotes.status.insert(1, 1);
        assert_eq!(s.run(Request::Register(3, 1), OWNER, open), Ok(Err(0xee)));
        s.quotes.status.remove(&1);
        assert_eq!((s.market.encode(), s.quotes.clone()), orig);

        // A first listing at price one needs neither stake nor an auction.
        s.balance = 0;
        assert_eq!(s.run(request.clone(), OWNER, open), Ok(Ok(())));
        assert_eq!(s.market.pairs.tokens[3].listed, [2]);
        let pair = s.market.pairs.pairs[2];
        assert_eq!((pair.base, pair.quote, pair.registered.parts()), (3, 0, (739_252, 8, 9_000_007)));
        assert_eq!(s.market.pairs.books[2], PairBook { spot: 2, px: 1_000_000 });
        assert_eq!(s.market.reserves.keys().copied().collect::<Vec<_>>(), [1]);
        assert_eq!(s.quotes, orig.1);
        assert!(s.spot.token_fees_collected.is_empty());
        assert_eq!(s.run(request, OWNER, open), Ok(Err(0x190)));
    }

    #[test]
    fn another_listing_charges_the_auction_once_without_seeding_a_reserve() {
        use clearinghouse::spot_clearinghouse::SpotBalance;
        let mut s = State::new();
        s.new_base();
        let open = (0, false, false);
        assert_eq!(s.arm(14), Ok(Ok(())));
        assert_eq!(s.run(Request::Register(3, 0), OWNER, open), Ok(Ok(())));
        let payer = [12; 20];
        let second = Request::Register(3, 1);
        let reserve = s.market.reserves[&2];
        s.market.pairs.deploy_auction = Some(Slot {
            bucket_millis: 1000,
            bucket_id: now().unix_millis() / 1000,
            start_price: 100,
            floor: 100,
            token: 0,
            ..Default::default()
        });
        s.spot.user_states.entry(payer).or_default().insert(0, SpotBalance { total: 129, hold: 30, entry_ntl: 7 });
        assert_eq!(s.run(second.clone(), payer, open), Ok(Err(0x18f)));
        assert_eq!(s.market.pairs.pairs.len(), 4);
        s.spot.user_states.get_mut(&payer).unwrap().get_mut(&0).unwrap().total += 1;
        assert_eq!(s.run(Request::Register(3, 0), payer, open), Ok(Err(0xee)));
        assert!(s.spot.token_fees_collected.is_empty());
        assert_eq!(s.run(second.clone(), payer, open), Ok(Ok(())));
        assert_eq!(s.spot.user_states[&payer][&0], SpotBalance { total: 30, hold: 30, entry_ntl: 7 });
        assert_eq!(s.spot.token_fees_collected[&0], 100);
        assert_eq!(s.market.pairs.deploy_auction.as_ref().unwrap().paid, Some(100));
        assert_eq!(s.market.pairs.tokens[3].listed, [3, 4]);
        assert_eq!(s.market.pairs.books[4], PairBook { spot: 4, px: 1_000_000 });
        assert_eq!(s.market.reserves.keys().copied().collect::<Vec<_>>(), [1, 2]);
        assert_eq!(s.market.reserves[&2].quantity_38, reserve.quantity_38);
        assert_eq!(s.run(second, payer, open), Ok(Err(0x18c)));
        assert_eq!(s.spot.token_fees_collected[&0], 100);
        s.quotes.status.insert(3, 0);
        // A zero sender reaches duplicate detection without a bid.
        assert_eq!(s.run(Request::Register(1, 3), [0; 20], open), Ok(Err(0xee)));
        assert_eq!(s.market.pairs.pairs.len(), 5);
        assert_eq!(s.arm(15), Ok(Ok(())));
        assert_eq!(s.market.reserves.keys().copied().collect::<Vec<_>>(), [1]);
    }

    #[test]
    fn stake_selection_and_disable_use_distinct_quote_and_pair_keys() {
        let mut s = State::new();
        assert_eq!(s.arm(14), Ok(Ok(())));
        // A second base in the same quote contributes no second stake unit.
        s.new_base();
        assert_eq!(s.run(Request::Register(3, 1), OWNER, (0, false, false)), Ok(Ok(())));
        assert!(!s.market.reserves.contains_key(&3));
        s.market.reserves.insert(3, ReserveAccumulator { spot_30: 3, ..s.market.reserves[&2] });
        let entries = |state: &State, chain| {
            state.market.stake_entries(OWNER, chain, &state.spot, &state.validators, &state.quotes).unwrap()
        };
        assert_eq!(entries(&s, ChainName::Mainnet), [Entry { is_disabled: false, disabled_at_secs: None }]);
        assert!(entries(&s, ChainName::Testnet).is_empty());
        s.spot.tokens[1].name = "USDT0".into();
        assert!(entries(&s, ChainName::Mainnet).is_empty());
        s.spot.tokens[1].name = "AQ".into();
        let price = Some(node115_assets::Px(123));
        let mut live = Book::from_open_orders(BookKind::Spot, price, [], &mut NoopOverflowSink).unwrap();
        live.note_owner(OWNER);
        *s.books.entry_or_default(10_002) = live;
        s.market.outcome_fixed.insert(3);
        let before = s.market.encode();
        assert!(s.arm(15).is_err());
        assert_eq!(s.quotes.status[&1], 0);
        assert_eq!(s.market.encode(), before);
        assert!(s.books.get(&10_002).unwrap().has_owner(&OWNER));
        s.market.outcome_fixed.clear();
        assert_eq!(s.arm(15), Ok(Ok(())));
        let cleared = s.books.get(&10_002).unwrap();
        assert!(!cleared.has_owner(&OWNER));
        assert_eq!(cleared.last_trade_px(), price);
        assert!(s.books.get(&10_000).unwrap().has_owner(&OWNER));
        assert_eq!(s.market.reserves.keys().copied().collect::<Vec<_>>(), [1]);
    }

    #[test]
    fn book_and_pair_errors_straddle_the_quote_write() {
        let mut s = State::new();
        s.spot.tokens[2].name = "other".into();
        assert_eq!(s.arm(14), Ok(Err(0x10a)));
        s.spot.tokens[2].name = "HYPE".into();
        let books = std::mem::take(&mut s.books);
        assert_eq!(s.arm(14), Ok(Err(0xee))); // empty book
        assert!(!s.quotes.status.contains_key(&1));
        s.books = books;
        s.market.pairs.books[1].px = 0;
        assert_eq!(s.arm(14), Ok(Err(0x152))); // native pair registration
        assert_eq!(s.quotes.status[&1], 0);
        assert!(s.quotes.first_enabled.contains_key(&1));
        assert_eq!(s.market.pairs.pairs.len(), 2);
        assert_eq!(s.arm(15), Ok(Ok(()))); // no quoted pair to sweep
    }

    #[test]
    fn unsupported_cancellation_and_missing_inputs_never_publish_a_partial_update() {
        let mut s = State::new();
        let request = wire(14, 1);
        let orig = s.quotes.clone();
        for request in [request.clone(), Request::Register(1, 0)] {
            for (market, quotes) in [(false, true), (true, false)] {
                let result = apply(
                    request.clone(),
                    OWNER,
                    ChainName::Mainnet,
                    now(),
                    &mut s.spot,
                    &s.validators,
                    market.then_some(&mut s.market),
                    quotes.then_some(&mut s.quotes),
                    (&mut s.books, false),
                    (0, false, false),
                    |_, _| panic!("stake before market or quotes"),
                );
                assert!(result.is_err());
                assert_eq!(s.quotes, orig);
            }
        }
        let unavailable = |_, _: &[Entry]| Err("stake snapshot missing".to_owned());
        let result = apply(
            request,
            OWNER,
            ChainName::Mainnet,
            now(),
            &mut s.spot,
            &s.validators,
            Some(&mut s.market),
            Some(&mut s.quotes),
            (&mut s.books, false),
            (0, false, false),
            unavailable,
        );
        assert_eq!(result, Err("stake snapshot missing".into()));
        assert_eq!(s.quotes, orig);
        let missing = std::mem::take(&mut s.validators);
        assert!(s.arm(14).is_err());
        s.validators = missing;
        assert_eq!(s.arm(14), Ok(Ok(())));
        let before = (s.quotes.clone(), s.market.encode());
        s.twaps = true;
        assert!(s.arm(15).unwrap_err().contains("TWAP"));
        assert_eq!((&s.quotes, s.market.encode()), (&before.0, before.1.clone()));
        s.twaps = false;
        let live = s.books.get(&10_000).unwrap().clone();
        *s.books.entry_or_default(10_002) = live;
        assert!(s.arm(15).unwrap_err().contains("resting"));
        assert_eq!((s.quotes, s.market.encode()), before);
    }

    #[test]
    fn market_checkpoint_preserves_reserve_bits_and_rejects_truncation() {
        let mut s = State::new();
        s.market.outcome_fixed.insert(0);
        s.market.outcome_links.insert(0, 42);
        s.market.pairs.deploy_auction = Some(Slot {
            paid: Some(10),
            bucket_millis: 1000,
            bucket_id: 2,
            start_price: 8,
            floor: 4,
            token: 0,
            ip: None,
        });
        s.market.reserves.get_mut(&1).unwrap().value_10 = f64::from_bits(0x7ff8_0000_0000_00ab);
        let bytes = s.market.encode();
        for cut in 0..bytes.len() {
            assert!(SpotMarketInputs::decode(&mut &bytes[..cut]).is_err(), "cut {cut}");
        }
        let mut slice = bytes.as_slice();
        let market = SpotMarketInputs::decode(&mut slice).unwrap();
        assert!(slice.is_empty());
        assert_eq!(market.encode(), bytes);
        assert_eq!(market.pairs, s.market.pairs);
        assert_eq!(market.reserves[&1].value_10.to_bits(), 0x7ff8_0000_0000_00ab);
        s.spot.tokens[1].name = "HYPE".into();
        assert!(s.arm(14).is_err());
        s.spot.tokens[1].name = "AQ".into();
        for bad in [vec![usize::MAX], vec![0, 0], vec![]] {
            s.market.pairs.tokens[1].listed = bad;
            assert!(s.arm(14).is_err());
        }
    }
}

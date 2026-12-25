//! Signed spotDeploy actions on a registered token, one block each, with the sends and
//! cancels that its freeze set refuses. RE-004-i3908-spot-token-actions-block.
use super::*;
use crate::spot_deploy::{MAX_FROZEN, TAG_AFTER_GENESIS};
use crate::spot_token_deployment::{SpotTokenInputs, TokenRegistration};
use action_dispatch::checks::FROZEN_TOKEN;
use action_wire::user::nested::SpotDeploy;
use action_wire::user::orders::{Cancel, OrderAction};
use action_wire::user::{DataMode, UserAction, UserSignedAction};
use clearinghouse::spot_clearinghouse::{HYPERLIQUIDITY_ADDRESS, SpotBalance, TokenGenesis};
use node115_assets::{Px, Side, Sz};
use node115_orderbook::trigger::{Tpsl, TriggerCondition, TriggerOrder};
use node115_orderbook::twap::ActiveTwap;
use node115_orderbook::twap_advance::Moment;

const THIRD: Address = [0x33; 20];
const FUNDS: SpotBalance = SpotBalance { total: 10_000_000_000, hold: 0, entry_ntl: 0 };
/// One whole token.
const UNIT_WEI: u64 = 100_000_000;
const ID: [u8; 16] = [0x1d; 16];
/// 100 million lots of a token with two size and eight wei decimals.
const SUPPLY: u64 = 100_000_000 * 1_000_000;

/// Token 1 is `OWNER`'s, with pair 0 against USDC and two resting orders of `OWNER`.
fn node(home: &Home) -> NodeEngine {
    let mut node = home.engine();
    let time = crate::perp_ledger::exchange_time(START).unwrap();
    let row = TokenRegistration { full_name: None, time, gas_wei: 0, gas_token: 0 };
    node.ledgers.deployment.as_mut().unwrap().spot_tokens =
        Some(SpotTokenInputs { registrations: [(1, row)].into(), ..Default::default() });
    node.ledgers.token_ids.insert(ID, 1);
    // `spotSend` needs a DEX.
    node.ledgers.perps.markets.push(crate::perp_ledger::PerpMarket {
        name: "BTC".into(),
        sz_decimals: 2,
        margin_table: 1,
        oracle_px: 10,
        mark_px: 10,
    });
    for user in [OWNER, OTHER, THIRD] {
        node.ledgers.spot.user_states.entry(user).or_default().extend([(0, FUNDS), (1, FUNDS)]);
    }
    node
}

/// A block a millisecond, because a nonce serves once.
struct Chain(NodeEngine, u64);

impl Chain {
    fn run(&mut self, user: Address, bytes: Vec<u8>) -> ActionResult {
        self.1 += 1;
        let block = block(&mut self.0, user, self.1, &bytes);
        let root = self.0.apply_block(block).unwrap();
        assert_eq!(root, self.0.compute_state_root().unwrap());
        self.0.last_action_results()[0].clone()
    }

    fn deploy(&mut self, user: Address, action: SpotDeploy<'_>) -> ActionResult {
        self.run(user, spot_wire(action))
    }

    fn freeze(&mut self, user: Address, freeze: bool) -> ActionResult {
        self.deploy(OWNER, SpotDeploy::FreezeUser { token: 1, user, freeze })
    }

    /// Whoever the fixed signature gives for this send has a balance of both tokens.
    /// `freeze` freezes them in the block before.
    fn send(&mut self, freeze: bool, to: Address, token: &str) -> ActionResult {
        let time = self.1 + 2;
        let mut signature_chain_id_le = [0; 32];
        signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
        let destination = &crate::engine::format_hex_20(&to);
        let action = UserAction::SpotSend { destination, token, amount: "1", time };
        let action = UserSignedAction { signature_chain_id_le, chain: ChainSelector::Testnet, action };
        let action = &action.encode(ContainerMode::Map, DataMode::Binary).unwrap();
        let mut signature = [1; 65];
        signature[64] = 27;
        let record =
            SignedAction { signature, vault_address: None, action, is_frontend: false, nonce: time, expires_after: None };
        let from = record.recover_named_signer(ChainSelector::Testnet, &verification_primitives().curve).unwrap();
        self.0.ledgers.spot.user_states.entry(from).or_default().extend([(0, FUNDS), (1, FUNDS)]);
        if freeze {
            assert_eq!(self.freeze(from, true), Applied);
        } else {
            self.1 += 1;
        }
        let result = self.run(OWNER, action.clone());
        let paid = if token == "USDC" { 0 } else { 1 };
        let sent = if result == Applied { UNIT_WEI } else { 0 };
        assert_eq!(self.total(from, paid), FUNDS.total - sent);
        result
    }

    fn cancel(&mut self, user: Address, assets: &[u32]) -> ActionResult {
        let cancels = assets.iter().map(|&asset| Cancel { asset, oid: 77 }).collect();
        self.run(user, OrderAction::Cancel { cancels, f: false }.encode(ContainerMode::Map).unwrap())
    }

    fn frozen(&self) -> Option<Vec<Address>> {
        let market = self.0.deployment().unwrap().spot_market.as_ref().unwrap();
        market.frozen.get(&1).map(|users| users.iter().copied().collect())
    }

    fn total(&self, user: Address, token: usize) -> u64 {
        self.0.ledgers.spot.user_balance(&user, token).total
    }
}

#[test]
fn a_full_name_is_set_once_by_the_deployer() {
    let home = Home::new("full-name");
    let mut chain = Chain(node(&home), START);
    let set = |full_name| SpotDeploy::SetFullName { token: 1, full_name };
    let long = "x".repeat(101);
    assert_eq!(chain.deploy(OTHER, set("Aqua")), Rejected(0xef));
    assert_eq!(chain.deploy(OWNER, set(&long)), Rejected(0x158));
    assert_eq!(chain.deploy(OWNER, set(&long[..51])), Rejected(0xee));
    assert_eq!(chain.deploy(OWNER, set("Aqua")), Applied);
    let mut chain = Chain(home.reopen(chain.0), chain.1);
    assert_eq!(chain.deploy(OWNER, set("Other")), Rejected(0xee));
    let tokens = chain.0.deployment().unwrap().spot_tokens.as_ref().unwrap();
    assert_eq!(tokens.registrations[&1].full_name.as_deref(), Some("Aqua"));

    // The name of a token without a registration row is not known. A refusal does not need it.
    chain.0.ledgers.deployment.as_mut().unwrap().spot_tokens = None;
    assert_eq!(chain.deploy(OTHER, set("Aqua")), Rejected(0xef));
    let unknown = block(&mut chain.0, OWNER, chain.1 + 1, &spot_wire(set("Aqua")));
    let before = chain.0.ledgers.encode();
    assert!(matches!(chain.0.apply_block(unknown), Err(EngineError::BlockActions(_))));
    assert_eq!(chain.0.ledgers.encode(), before);
}

#[test]
fn a_frozen_user_cannot_send_receive_or_cancel() {
    let home = Home::new("freeze");
    let mut chain = Chain(node(&home), START);
    let token = format!("AQ:0x{}", "1d".repeat(16));
    let enable = || SpotDeploy::EnableFreezePrivilege { token: 1 };
    let revoke = || SpotDeploy::RevokeFreezePrivilege { token: 1 };
    let frozen = Rejected(FROZEN_TOKEN);

    assert_eq!(chain.freeze(OTHER, true), Rejected(0xee));
    assert_eq!(chain.deploy(OTHER, enable()), Rejected(0xef));
    assert_eq!(chain.frozen(), None);
    assert_eq!(chain.deploy(OWNER, enable()), Applied);
    assert_eq!(chain.send(false, OTHER, &token), Applied);
    assert_eq!(chain.freeze(OTHER, true), Applied);
    let mut chain = Chain(home.reopen(chain.0), chain.1);
    assert_eq!(chain.frozen(), Some(vec![OTHER]));

    assert_eq!(chain.send(false, OTHER, &token), frozen); // 0x3c49440
    assert_eq!(chain.send(false, OTHER, "USDC"), Applied);
    assert_eq!(chain.send(true, THIRD, &token), frozen); // 0x2c202b0
    assert_eq!(chain.send(true, THIRD, "USDC"), Applied);
    // The dispatcher asks for the sender before 0x2bfd360 looks at the receiver.
    assert_eq!(chain.send(true, HYPERLIQUIDITY_ADDRESS, &token), frozen);
    assert_eq!(chain.send(false, HYPERLIQUIDITY_ADDRESS, &token), Rejected(0x1c));
    assert_eq!(chain.frozen().unwrap().len(), 4);
    // One row of the token's pair refuses the action. Pair 1 is HYPE against USDC.
    assert_eq!(chain.cancel(OTHER, &[10_001, 10_000]), frozen);
    assert!(matches!(chain.cancel(OTHER, &[10_001]), ActionResult::Cancelled(_)));
    assert!(matches!(chain.cancel(THIRD, &[10_000]), ActionResult::Cancelled(_)));

    assert_eq!(chain.deploy(OWNER, revoke()), Rejected(0xee));
    assert_eq!(chain.freeze(OTHER, false), Applied);
    assert_eq!(chain.send(false, OTHER, &token), Applied);
    assert!(matches!(chain.cancel(OTHER, &[10_000]), ActionResult::Cancelled(_)));
    // Enabling it again releases everyone (0x2c56d43).
    assert_eq!(chain.freeze(THIRD, true), Applied);
    assert_eq!(chain.deploy(OWNER, enable()), Applied);
    assert_eq!(chain.frozen(), Some(vec![]));
    let mut chain = Chain(home.reopen(chain.0), chain.1);
    assert_eq!(chain.frozen(), Some(vec![]));
    assert_eq!(chain.deploy(OWNER, revoke()), Applied);
    assert_eq!(chain.frozen(), None);
    assert_eq!(chain.freeze(OTHER, true), Rejected(0xee));

    let market = chain.0.ledgers.deployment.as_mut().unwrap().spot_market.as_mut().unwrap();
    // The other side of a pair counts too.
    market.frozen.insert(0, [THIRD].into());
    let full = (0..MAX_FROZEN as u64).map(|i| crate::usd::prefixed(1, i)).collect();
    market.frozen.insert(1, full);
    assert_eq!(chain.freeze(OTHER, true), Rejected(0xee));
    assert_eq!(chain.cancel(THIRD, &[10_001]), frozen);
    // A checkpoint names only tokens that exist.
    let mut ledgers = Ledgers::decode(CHAIN, &chain.0.ledgers.encode()).unwrap();
    ledgers.deployment.as_mut().unwrap().spot_market.as_mut().unwrap().frozen.insert(3, Default::default());
    let error = Ledgers::decode(CHAIN, &ledgers.encode()).err();
    assert_eq!(error.as_deref(), Some("spotDeploy freeze set of an unknown token"));
}

/// The freeze sets were once behind the DEXes, where the section after them was read as theirs.
#[test]
fn a_checkpoint_keeps_the_freeze_sets_beside_the_later_sections() {
    let home = Home::new("freeze-section");
    let mut node = node(&home);
    let ledgers = &mut node.ledgers;
    ledgers.disabled_nodes.validators = [[93; 20]].into();
    ledgers.l1_votes = Some(crate::l1_votes::L1Votes::sample());
    for frozen in [Default::default(), std::collections::BTreeMap::from([(1, [OTHER].into())])] {
        ledgers.deployment.as_mut().unwrap().spot_market.as_mut().unwrap().frozen = frozen.clone();
        let bytes = ledgers.encode();
        let back = Ledgers::decode(CHAIN, &bytes).unwrap();
        assert_eq!(back.encode(), bytes);
        assert_eq!(back.deployment.as_ref().unwrap().spot_market.as_ref().unwrap().frozen, frozen);
        assert_eq!(back.disabled_nodes.validators, [[93; 20]].into());
    }
}

#[test]
fn freezing_a_user_cancels_their_orders_in_the_pairs_of_the_token() {
    let home = Home::new("freeze-orders");
    let mut chain = Chain(node(&home), START);
    let orders = |chain: &Chain| {
        let book = chain.0.ledgers.books.get(&10_000).unwrap();
        book.open_orders().iter().map(|order| (order.oid, order.user)).collect::<Vec<_>>()
    };
    let hold = |chain: &Chain, token| chain.0.ledgers.spot.user_balance(&OWNER, token).hold;
    let freeze = SpotDeploy::FreezeUser { token: 1, user: OWNER, freeze: true };
    // Ten lots each: a bid at 999,999 holds USDC, an ask holds the token.
    let held = [9_999_990, 10_000_000];
    for (token, held) in held.into_iter().enumerate() {
        chain.0.ledgers.spot.user_states.get_mut(&OWNER).unwrap().get_mut(&token).unwrap().hold = held;
    }
    assert_eq!(orders(&chain), [(1, OWNER), (2, OWNER)]);
    assert_eq!(chain.deploy(OWNER, SpotDeploy::EnableFreezePrivilege { token: 1 }), Applied);
    // Someone else's freeze leaves them.
    assert_eq!(chain.freeze(OTHER, true), Applied);
    assert_eq!((orders(&chain).len(), hold(&chain, 0), hold(&chain, 1)), (2, held[0], held[1]));

    // A trigger order is one of a perpetual market (`0x104`) and stays. A TWAP does not name
    // its market here, so the block is refused.
    let trigger = TriggerCondition { is_market: false, trigger_px: Px(48_000), tpsl: Tpsl::Sl };
    chain.0.ledgers.triggers.insert(TriggerOrder {
        oid: 101,
        user: OWNER,
        side: Side::Bid,
        limit_px: Px(49_000),
        sz: Sz(500),
        reduce_only: false,
        is_position_tpsl: false,
        trigger,
        timestamp: START,
        cloid: None,
        peer_oid: None,
    });
    let twap =
        ActiveTwap { twap_id: 1, user: OTHER, side: Side::Bid, reduce_only: false, randomize: false, tick: 1 };
    chain.0.ledgers.twaps.add_twap(twap, Sz(1), 1.0, Moment::new(1, 2, 3).unwrap());
    let refused = block(&mut chain.0, OWNER, chain.1 + 1, &spot_wire(freeze.clone()));
    let before = chain.0.ledgers.encode();
    assert!(matches!(chain.0.apply_block(refused), Err(EngineError::BlockActions(_))));
    assert_eq!(chain.0.ledgers.encode(), before);
    chain.0.ledgers.twaps = Default::default();

    assert_eq!(chain.deploy(OWNER, freeze), Applied);
    let mut chain = Chain(home.reopen(chain.0), chain.1);
    assert_eq!((orders(&chain), hold(&chain, 0), hold(&chain, 1)), (vec![], 0, 0));
    assert!(chain.0.ledgers.triggers.get(101).is_some());
    assert_eq!([0, 1].map(|token| chain.total(OWNER, token)), [FUNDS.total; 2]);
    assert_eq!(chain.frozen(), Some(vec![OTHER, OWNER]));
    // Someone frozen can be frozen again.
    assert_eq!(chain.freeze(OWNER, true), Applied);
}

#[test]
fn a_staged_genesis_is_paid_and_prices_the_book() {
    let home = Home::new("genesis");
    let mut start = node(&home);
    for rows in start.ledgers.spot.user_states.values_mut() {
        rows.remove(&1);
    }
    start.ledgers.sub_accounts = crate::sub_accounts::SubAccounts::default();
    start.ledgers.vaults.insert([0x44; 20], OTHER, "", false);
    // The book has traded since its registration at 1,000,000.
    start.ledgers.books.get_mut(&10_000).unwrap().set_last_trade_px(Px(1_000_001));
    let mut chain = Chain(start, START);
    let stage = |rows: Vec<(Address, &'static str)>| SpotDeploy::UserGenesis {
        token: 1,
        user_and_wei: rows,
        existing_token_and_wei: vec![],
        blacklist_users: None,
    };
    let supply = SUPPLY.to_string();
    let genesis = |no_hyperliquidity| SpotDeploy::Genesis { token: 1, max_supply: &supply, no_hyperliquidity };
    let after = Rejected(TAG_AFTER_GENESIS);

    assert_eq!(chain.deploy(OWNER, genesis(true)), after); // nothing is staged
    assert_eq!(chain.deploy(OTHER, stage(vec![(OTHER, "1")])), Rejected(0xef));
    assert_eq!(chain.deploy(OWNER, stage(vec![([0x44; 20], "1")])), Rejected(0xee)); // a vault
    assert_eq!(chain.deploy(OWNER, stage(vec![(OTHER, "1x")])), Rejected(0xbc));
    assert!(chain.0.ledgers.spot.token_to_genesis.is_empty());
    let rows = vec![(OTHER, "40000000000000"), (HYPERLIQUIDITY_ADDRESS, "1000000000000")];
    assert_eq!(chain.deploy(OWNER, stage(rows)), Applied);
    assert_eq!(chain.deploy(OWNER, stage(vec![(THIRD, "59000000000000")])), Applied);
    let mut chain = Chain(home.reopen(chain.0), chain.1);
    let staged: TokenGenesis = chain.0.ledgers.spot.token_to_genesis[&1].clone();
    assert_eq!(staged.user_balances.values().sum::<u64>(), SUPPLY);

    assert_eq!(chain.deploy(OWNER, genesis(true)), after); // Hyperliquidity has a balance
    assert_eq!(chain.total(OTHER, 1), 0);
    let px = |chain: &Chain| {
        let market = chain.0.deployment().unwrap().spot_market.as_ref().unwrap();
        (market.pairs.books[0].px, chain.0.ledgers.books.get(&10_000).unwrap().last_trade_px())
    };
    assert_eq!(px(&chain), (1_000_000, Some(Px(1_000_001))));
    assert_eq!(chain.deploy(OWNER, genesis(false)), Applied);
    let mut chain = Chain(home.reopen(chain.0), chain.1);
    let totals = [OTHER, THIRD, HYPERLIQUIDITY_ADDRESS, OWNER].map(|user| chain.total(user, 1));
    assert_eq!(totals, [40_000_000_000_000, 59_000_000_000_000, 1_000_000_000_000, 0]);
    assert_eq!(chain.0.ledgers.spot.token_to_max_supply[&1], SUPPLY);
    assert_eq!(chain.0.ledgers.spot.token_to_genesis[&1], staged);
    // 10^12 * 10^(8 - 2) / supply
    assert_eq!(px(&chain), (10_000, Some(Px(10_000))));

    assert_eq!(chain.deploy(OWNER, genesis(false)), after);
    assert_eq!(chain.deploy(OWNER, stage(vec![(OTHER, "1")])), after);
    assert_eq!(chain.deploy(OWNER, SpotDeploy::EnableFreezePrivilege { token: 1 }), after);
}

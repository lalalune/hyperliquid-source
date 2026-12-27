//! RE-010 #3924. Signed `validatorL1Vote` actions of three validators with
//! equal stake. The third vote decides, and only then does the state change.
//! For the outcomes less stake decides.
use super::*;
use crate::epochs::EpochTracker;
use crate::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use crate::l1_votes::{Counters, L1Votes, Outcomes};
use crate::spot_token_deployment::SpotTokenInputs;
use action_dispatch::l1_vote::VoteKey;
use action_wire::user::nested::outcome::{
    AssociateNamedOutcome, EvmRebalance, KeywordHint, OutcomeDescription, OutcomeOperation, OutcomeTemplate, Question,
    StandaloneOutcome, TemplateGroup, TemplateRole, ValidatorL1Vote as Vote,
};
use clearinghouse::spot_clearinghouse::SpotBalance;
use node115_assets::{Px, Side, Sz};
use node115_base::bucket_guard::BucketGuard;
use node115_orderbook::trigger::{Tpsl, TriggerCondition, TriggerOrder};
use node115_staking::delegation::ActiveValidatorStake;
use node115_staking::jailing::JailingTime;
use node115_staking::validator_lifecycle::{RegisteredValidator, ValidatorProfileInput};
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;

fn action(ms: u64, bytes: &[u8]) -> SignedAction<'_> {
    let mut signature = [1; 65];
    signature[64] = 27;
    SignedAction { signature, vault_address: None, action: bytes, is_frontend: false, nonce: ms, expires_after: None }
}

fn send(node: &mut NodeEngine, ms: u64, actions: &[SignedAction<'_>]) -> Result<Vec<ActionResult>, EngineError> {
    node.refresh_state_root();
    let block = NodeBlock {
        height: node.latest_height() + 1,
        round: node.latest_round() + 1,
        proposer_id: 1,
        tx_payload: encode_payload(ms, actions).unwrap(),
        evm_kvs_writes: vec![],
    };
    node.apply_block(block)?;
    Ok(node.last_action_results().to_vec())
}

fn vote(vote: Vote<'_>) -> Vec<u8> {
    NestedAction::ValidatorL1Vote(vote).encode(ContainerMode::Map).unwrap()
}

/// The keys that three votes for `bytes` recover to, one in each millisecond,
/// become the only validators.
fn install(node: &mut NodeEngine, ms: u64, bytes: &[u8]) {
    install_with(node, ms, bytes, [100; 3]);
}

fn install_with(node: &mut NodeEngine, ms: u64, bytes: &[u8], stakes: [u64; 3]) {
    let curve = &verification_primitives().curve;
    let (validators, delegations) = (&mut node.ledgers.validators, &mut node.ledgers.delegations);
    validators.permissionless = true;
    validators.validators.clear();
    delegations.active_stakes.clear();
    for (i, stake) in (0..).zip(stakes) {
        let key = action(ms + i, bytes).recover_named_signer(ChainSelector::Testnet, curve).unwrap();
        let profile = ValidatorProfileInput {
            node_ip: [8, 8, 8, i as u8],
            name: "name".into(),
            description: String::new(),
            commission_bps: 500,
            disable_delegations: false,
            signer: key,
        };
        let at = JailingTime::new(739_000, 0, 0);
        let row = RegisteredValidator { profile, registered_at: at, last_signer_or_ip_change: at, total_delegated: stake };
        validators.validators.insert(key, row);
        delegations.active_stakes.insert(key, ActiveValidatorStake { epoch_min_stake: stake, current_stake: stake });
    }
}

/// Asset 0 of the main DEX.
fn list_btc(node: &mut NodeEngine) {
    let market = crate::perp_ledger::PerpMarket {
        name: "BTC".into(),
        sz_decimals: 2,
        margin_table: 1,
        oracle_px: 10,
        mark_px: 10,
    };
    node.ledgers.perps.markets.push(market);
}

/// The replies to three votes, each in its own block.
fn poll(node: &mut NodeEngine, ms: u64, bytes: &[u8]) -> [ActionResult; 3] {
    install(node, ms, bytes);
    [0, 1, 2].map(|i| {
        let [reply] = send(node, ms + i, &[action(ms + i, bytes)]).unwrap().try_into().unwrap();
        reply
    })
}

/// The replies of `/info` over HTTP. The node comes back for the next block.
fn served<const N: usize>(node: NodeEngine, requests: [&str; N]) -> (NodeEngine, [String; N]) {
    let node = Arc::new(RwLock::new(node));
    let config =
        HttpServerConfig { bind_addr: (Ipv4Addr::LOCALHOST, 0).into(), serve_info: true, serve_evm_rpc: false };
    let server = LocalHttpServer::start(Arc::clone(&node), config).unwrap();
    let replies = requests.map(|request| {
        let reply = http_post(server.local_addr(), "/info", request).unwrap();
        assert_eq!(reply.status_code, 200, "{request}: {}", reply.body);
        reply.body
    });
    server.stop();
    (Arc::into_inner(node).unwrap().into_inner().unwrap(), replies)
}

fn engine(home: &Home) -> NodeEngine {
    let mut node = home.engine();
    apply(&mut node, OWNER, START, register("xyz", "xyz:NEW", true), Applied);
    apply(&mut node, OWNER, START + 1, append("xyz:TWO", "12.125", None), Applied);
    apply(&mut node, OWNER, START + 2, halt("xyz:NEW", false), Applied);
    apply(&mut node, OWNER, START + 3, halt("xyz:TWO", false), Applied);
    node.ledgers.deployment.as_mut().unwrap().spot_tokens = Some(SpotTokenInputs::default());
    node.ledgers.epochs = EpochTracker { period: 1, n_keep: 1, ..Default::default() };
    node.ledgers.l1_votes = Some(L1Votes::new(0.0, true, BucketGuard::new(HOUR)));
    node
}

/// The DEX `xyz` with two markets, for steps of a block without signatures.
pub(crate) fn ledgers_with_a_dex(name: &str) -> Ledgers {
    let home = Home::new(name);
    let bytes = engine(&home).ledgers.encode();
    Ledgers::decode(CHAIN, &bytes).unwrap()
}

fn market(node: &NodeEngine) -> (Vec<u64>, DisabledState) {
    let dex = node.deployment().unwrap().dex("xyz").unwrap();
    let DexMetadata::Hip3 { state, .. } = &dex.metadata else { unreachable!() };
    (dex.clearinghouse.halted().iter().copied().collect(), state.disabled_state)
}

#[test]
fn the_third_validator_halts_a_market_and_disables_a_dex() {
    let home = Home::new("l1-halt");
    let mut node = engine(&home);
    let (bytes, ms) = (vote(Vote::D("xyz:NEW")), START + 10);
    install(&mut node, ms, &bytes);
    for i in 0..2 {
        assert_eq!(send(&mut node, ms + i, &[action(ms + i, &bytes)]).unwrap(), [Applied]);
        assert_eq!(market(&node), (vec![], DisabledState::Na));
    }
    // The open vote is part of the checkpoint.
    let mut node = home.reopen(node);
    let open = |node: &NodeEngine| {
        node.ledgers.l1_votes.as_ref().unwrap().tracked().map(|(key, done)| (key.clone(), done)).collect::<Vec<_>>()
    };
    assert_eq!(open(&node), [(VoteKey::D(b"xyz:NEW".into()), false)]);
    assert_eq!(send(&mut node, ms + 2, &[action(ms + 2, &bytes)]).unwrap(), [Applied]);
    assert_eq!(open(&node), [(VoteKey::D(b"xyz:NEW".into()), true)]);
    assert_eq!(market(&node), (vec![10_000], DisabledState::Na));
    // The halt set the time that a halt of the deployer waits for.
    apply(&mut node, OWNER, START + 20, halt("xyz:TWO", true), Rejected(0x7d));

    assert_eq!(poll(&mut node, START + 30, &vote(Vote::P("xyz", true))), [Applied, Applied, Applied]);
    assert_eq!(market(&node), (vec![10_000, 10_001], DisabledState::ValidatorDisabled));
    apply(&mut node, OWNER, START + 40, halt("xyz:NEW", false), Rejected(0x178));
    assert_eq!(poll(&mut node, START + 50, &vote(Vote::P("xyz", false))), [Applied, Applied, Applied]);
    assert_eq!(market(&node), (vec![10_000, 10_001], DisabledState::Na));
    home.reopen(node);
}

#[test]
fn votes_restrict_a_user_and_keep_a_token_name() {
    let home = Home::new("l1-user");
    let mut node = engine(&home);
    let user = [0x33; 20];
    assert_eq!(poll(&mut node, START + 10, &vote(Vote::Q(user, true))), [Applied, Applied, Applied]);
    assert!(node.ledgers.restricted.contains(&user));
    assert_eq!(poll(&mut node, START + 20, &vote(Vote::Q(user, false))), [Applied, Applied, Applied]);
    assert!(!node.ledgers.restricted.contains(&user));
    for (at, owner) in [(30, OTHER), (40, user)] {
        assert_eq!(poll(&mut node, START + at, &vote(Vote::C("ABC", owner))), [Applied, Applied, Applied]);
        let tokens = node.deployment().unwrap().spot_tokens.as_ref().unwrap();
        assert_eq!(tokens.reservations, [("ABC".to_owned(), owner)].into());
    }
    home.reopen(node);
}

#[test]
fn a_refused_change_is_the_reply_to_the_deciding_vote() {
    let home = Home::new("l1-refused");
    let mut node = engine(&home);
    list_btc(&mut node);
    let before = rows(&node);
    let e = |token, treasury_staker| {
        Vote::E(EvmRebalance {
            token,
            technical_staker: [1; 20],
            treasury_staker,
            treasury_evm_address: [3; 20],
            evm_rebalance_contract: [4; 20],
        })
    };
    let refused = [
        (Vote::D("xyz:BAD"), 0x68),
        (Vote::D("qq:NEW"), 0x156),
        (Vote::P("", true), 0x156),
        (Vote::P("qq", true), 0x156),
        (Vote::G("BTC", true), 0x156),
        (Vote::G("BTC", false), 0x156),
        (Vote::G("ETH", false), 0x68),
        (Vote::G("xyz:BAD", true), 0x68),
        (e(99, [2; 20]), 0xfa),
        (e(1, [2; 20]), 0x101),
        (e(0, [1; 20]), 0x166),
    ];
    for (i, (choice, tag)) in refused.into_iter().enumerate() {
        let ms = START + 10 * (i as u64 + 1);
        assert_eq!(poll(&mut node, ms, &vote(choice)), [Applied, Applied, Rejected(tag)], "{i}");
    }
    // The checks before the tracker, which keeps none of these.
    let kept = node.ledgers.l1_votes.clone();
    for (i, (choice, tag)) in [
        (Vote::D("xyz:45678901234567890"), 0x155),
        (Vote::P(&"x".repeat(101), true), 0x158),
        (Vote::C("abc", OTHER), 0xfb),
    ]
    .into_iter()
    .enumerate()
    {
        let ms = START + 200 + 10 * i as u64;
        assert_eq!(poll(&mut node, ms, &vote(choice)), [(); 3].map(|()| Rejected(tag)));
    }
    // A key of no validator: without a profile, or off the list of those who may register.
    let bytes = vote(Vote::Q(OTHER, true));
    for (ms, permissionless, tag) in [(START + 300, true, 0x95), (START + 301, false, 0x98)] {
        node.ledgers.validators.permissionless = permissionless;
        assert_eq!(send(&mut node, ms, &[action(ms, &bytes)]).unwrap(), [Rejected(tag)]);
    }
    assert_eq!(node.ledgers.l1_votes, kept);
    assert_eq!(rows(&node), before);
}

/// 4% and 19% are the stake after one vote and after two.
const STAKES: [u64; 3] = [4, 15, 81];

/// A template takes a twentieth of the stake, and a description a fifth.
#[test]
fn votes_register_templates_and_describe_outcomes() {
    let home = Home::new("l1-outcome");
    let mut node = engine(&home);
    let markets = Outcomes::new(false, [(7, Default::default())].into(), [(8, Default::default())].into(), vec![]);
    *node.outcomes_mut() = Some(markets);
    let template = |id, role| OutcomeTemplate {
        id,
        role,
        name_and_description: ("Above {price}", "At {date}"),
        keyword_to_hint: vec![("price", KeywordHint::UDecimal), ("date", KeywordHint::Date)],
    };
    let new = |id, role| OutcomeOperation::RegisterTemplate(template(id, role));
    let group = |id, parent| {
        OutcomeOperation::RegisterTemplateGroup(TemplateGroup {
            question_template: template(id, TemplateRole::Question),
            named_outcome_templates: vec![template("low", TemplateRole::QuestionOutcome { parent })],
        })
    };
    let describe = |outcome| OutcomeOperation::ChangeOutcomeDescription(OutcomeDescription { outcome, description: "new" });
    let long = "n".repeat(101);
    let sides = |b| TemplateRole::StandaloneOutcome { side_names: ("Yes", b) };
    let cases = [
        (describe(7), Applied),
        (describe(8), Rejected(0xfc)),
        (new("one", sides("No")), Applied),
        (new("one", sides("No")), Rejected(0x191)),
        (new("two", sides("")), Rejected(0x191)),
        (new("two", sides(&long)), Rejected(0x158)),
        (new("two", TemplateRole::QuestionOutcome { parent: "one" }), Rejected(0x191)),
        (group("q", "one"), Rejected(0x191)),
        (group("q", "q"), Applied),
        (new("high", TemplateRole::QuestionOutcome { parent: "q" }), Applied),
    ];
    for (i, (operation, last)) in cases.into_iter().enumerate() {
        // A decided vote would take no other round.
        node.ledgers.l1_votes = Some(L1Votes::new(0.0, true, BucketGuard::new(HOUR)));
        let (bytes, ms) = (vote(Vote::O(operation)), START + 10 * (i as u64 + 1));
        install_with(&mut node, ms, &bytes, STAKES);
        let decides = if i < 2 { 2 } else { 1 };
        for j in 0..3 {
            let reply = if j == decides { last.clone() } else { Applied };
            let at = ms + j;
            assert_eq!(send(&mut node, at, &[action(at, &bytes)]).unwrap(), [reply], "{i} {j}");
            let decided = node.ledgers.l1_votes.as_ref().unwrap().tracked().map(|(_, done)| done).collect::<Vec<_>>();
            assert_eq!(decided, [j >= decides], "{i} {j}");
            // The open vote and the templates are part of the checkpoint.
            node = home.reopen(node);
        }
    }
    let outcomes = node.ledgers.outcomes.as_ref().unwrap();
    assert_eq!(outcomes.description(7), Some(&b"new"[..]));
    assert_eq!(outcomes.templates().map(|template| &template.id[..]).collect::<Vec<_>>(), [&b"high"[..], b"low", b"one", b"q"]);
}

#[test]
fn a_vote_for_new_outcome_tokens_is_not_decided_without_the_counters() {
    let home = Home::new("l1-outcome-tokens");
    let mut node = engine(&home);
    *node.outcomes_mut() = Some(Outcomes::new(false, [].into(), [].into(), vec![]));
    let new = |name| {
        vote(Vote::O(OutcomeOperation::RegisterTokensAndStandaloneOutcome(StandaloneOutcome {
            quote_token: 0,
            name_and_description: (name, ""),
            side_names: ("Yes", "No"),
        })))
    };
    assert_eq!(poll(&mut node, START + 10, &new("template:x")), [Rejected(0x191), Applied, Applied]);
    let (bytes, ms) = (new("x"), START + 20);
    install_with(&mut node, ms, &bytes, STAKES);
    assert_eq!(send(&mut node, ms, &[action(ms, &bytes)]).unwrap(), [Applied]);
    let before = node.ledgers.encode();
    assert!(send(&mut node, ms + 1, &[action(ms + 1, &bytes)]).is_err());
    assert_eq!(node.ledgers.encode(), before);
}

/// RE-010-node115-outcome-registration-ledger: a holder of the fallback gets
/// as much of each new outcome, and the count of a day ends with it.
#[test]
fn votes_make_outcomes_with_their_tokens_and_pairs() {
    let home = Home::new("l1-new-outcomes");
    let mut node = engine(&home);
    node.ledgers.begin_block = BucketGuard::new(1);
    let counters = Counters { next_outcome: 7, next_question: 3, daily_limit: 4, outcome_limit: 100, question_limit: 100, ..Default::default() };
    *node.outcomes_mut() = Some(Outcomes::new(false, [].into(), [].into(), vec![]).with_counters(counters));
    let market = |node: &NodeEngine| node.deployment().unwrap().spot_market.clone().unwrap();
    let (tokens, pairs) = (node.ledgers.spot.tokens.len(), market(&node).pairs.pairs.len());
    let args = |name| StandaloneOutcome { quote_token: 0, name_and_description: (name, ""), side_names: ("Yes", "No") };
    let question = vote(Vote::O(OutcomeOperation::RegisterTokensAndQuestion(Question {
        quote_token: 0,
        question_name_and_description: ("q", ""),
        fallback_name_and_description: ("other", ""),
        named_outcomes: vec![("one", "")],
    })));
    let named = |name| vote(Vote::O(OutcomeOperation::RegisterAndAssociateNamedOutcome(AssociateNamedOutcome { question: 3, args: args(name) })));
    // The first vote decides, and the others count for nothing.
    assert_eq!(poll(&mut node, START + 10, &question), [Applied, Applied, Applied]);
    assert_eq!(node.ledgers.spot.tokens.len(), tokens + 4);
    let new = market(&node);
    assert_eq!(new.pairs.pairs.len(), pairs + 4);
    assert_eq!(new.outcome_links, [(tokens, 7), (tokens + 1, 7), (tokens + 2, 8), (tokens + 3, 8)].into());
    assert!(new.pairs.books[pairs..].iter().all(|book| book.px == 50_000_000));

    let balance = SpotBalance { total: 30, hold: 5, entry_ntl: 0 };
    node.ledgers.spot.user_states.entry(OTHER).or_default().insert(tokens, balance);
    send(&mut node, START + 15, &[]).unwrap();
    let mut node = home.reopen(node);
    assert_eq!(poll(&mut node, START + 20, &named("two")), [Applied, Applied, Applied]);
    let held = |node: &NodeEngine, token| node.ledgers.spot.user_balance(&OTHER, token);
    assert_eq!(held(&node, tokens + 4), SpotBalance { total: 30, hold: 0, entry_ntl: 15_000 });
    assert_eq!(held(&node, tokens + 5), SpotBalance::default());

    let standalone = |name| vote(Vote::O(OutcomeOperation::RegisterTokensAndStandaloneOutcome(args(name))));
    assert_eq!(poll(&mut node, START + 30, &standalone("x")), [Applied, Applied, Applied]);
    assert_eq!(poll(&mut node, START + 40, &standalone("y")), [Rejected(0x191), Applied, Applied]);
    assert_eq!(poll(&mut node, START + DAY - 10, &standalone("z")), [Rejected(0x191), Applied, Applied]);
    let mut node = home.reopen(node);
    assert_eq!(poll(&mut node, START + DAY, &standalone("a")), [Applied, Applied, Applied]);
    let counters = node.ledgers.outcomes.as_ref().unwrap().counters().unwrap();
    assert_eq!((counters.next_outcome, counters.next_question, counters.outcomes_today), (12, 4, 1));
    assert_eq!(node.ledgers.spot.tokens.len(), tokens + 10);
    home.reopen(node);
}

#[test]
fn a_vote_blocks_the_growth_mode_until_the_next_one_lifts_it() {
    use action_wire::user::nested::perp::DeployerFee;
    use dex_registry::metadata_reader::GrowthMode::{self, Blocked, Disabled, Enabled};
    use dex_registry::registry::deployer_fees::deployer_fees;
    let home = Home::new("l1-growth");
    let mut node = engine(&home);
    let set = |scale, growth_mode| {
        wire(PerpDeploy::SetDeployerFees([("xyz:NEW", DeployerFee { scale, growth_mode })].into_iter().collect()))
    };
    let fees = |node: &NodeEngine| -> Vec<(u64, f64, GrowthMode, bool)> {
        let row = node.deployment().unwrap().dex("xyz").unwrap();
        let states = deployer_fees(&row.metadata).unwrap();
        states.iter().map(|(k, s)| (*k, s.fs, s.gm, s.lct.is_some())).collect()
    };
    let block = vote(Vote::G("xyz:NEW", false));
    let lift = vote(Vote::G("xyz:NEW", true));
    apply(&mut node, OWNER, START + 10, set("9.5", true), Applied);
    assert_eq!(fees(&node), [(10_000, 9.5, Enabled, true)]);
    // Nothing to lift.
    assert_eq!(poll(&mut node, START + 20, &lift), [Applied, Applied, Applied]);
    assert_eq!(fees(&node), [(10_000, 9.5, Enabled, true)]);
    assert_eq!(poll(&mut node, START + 30, &block), [Applied, Applied, Applied]);
    assert_eq!(fees(&node), [(10_000, 3.0, Blocked, false)]);
    let mut node = home.reopen(node);
    // The deployer has no wait after the vote, but gets no growth mode.
    apply(&mut node, OWNER, START + 40, set("2", true), Rejected(0xf7));
    apply(&mut node, OWNER, START + 41, set("2", false), Applied);
    assert_eq!(fees(&node), [(10_000, 2.0, Blocked, true)]);
    // One tracker entry for each choice: the decided `lift` is still kept.
    node.ledgers.l1_votes = Some(L1Votes::new(0.0, true, BucketGuard::new(HOUR)));
    assert_eq!(poll(&mut node, START + 50, &lift), [Applied, Applied, Applied]);
    assert_eq!(fees(&node), [(10_000, 2.0, Disabled, false)]);
    apply(&mut node, OWNER, START + 60, set("2", true), Applied);
    assert_eq!(fees(&node), [(10_000, 2.0, Enabled, true)]);
    home.reopen(node);
}

#[test]
fn a_vote_halts_a_market_of_the_main_dex() {
    let home = Home::new("l1-halt-main");
    let mut node = engine(&home);
    list_btc(&mut node);
    let dexes = market(&node);
    assert_eq!(poll(&mut node, START + 10, &vote(Vote::D("BTC"))), [Applied, Applied, Applied]);
    assert_eq!(node.ledgers.perps.halted, [0].into());
    assert_eq!(market(&node), dexes);
    // Deciding the same halt again (the tracker entry has expired) is a no-op
    // even with a trigger order present: the market is already halted, so
    // there is no fresh cleanup for the unnamed order to block.
    node.ledgers.triggers.insert(TriggerOrder {
        oid: 7,
        user: OTHER,
        side: Side::Bid,
        limit_px: Px(10),
        sz: Sz(1),
        reduce_only: false,
        is_position_tpsl: false,
        trigger: TriggerCondition { is_market: false, trigger_px: Px(11), tpsl: Tpsl::Sl },
        timestamp: 1,
        cloid: None,
        peer_oid: None,
    });
    node.ledgers.l1_votes = Some(L1Votes::new(0.0, true, BucketGuard::new(HOUR)));
    assert_eq!(poll(&mut node, START + 20, &vote(Vote::D("BTC"))), [Applied, Applied, Applied]);
    assert_eq!(node.ledgers.perps.halted, [0].into());
    let node = home.reopen(node);
    assert_eq!(node.ledgers.perps.halted, [0].into());
}

/// `meta`, `allPerpMetas` and the `meta` of `webData2` before the vote that decides, after it and after
/// a restart (RE-012-i11361-live-vote-and-halt-replies).
#[test]
fn a_halted_market_of_the_main_dex_is_delisted_in_the_replies() {
    let home = Home::new("l1-halt-replies");
    let mut node = engine(&home);
    list_btc(&mut node);
    let eth = crate::perp_ledger::PerpMarket { name: "ETH".into(), ..node.ledgers.perps.markets[0].clone() };
    node.ledgers.perps.markets.push(eth);
    let check = |node: NodeEngine, flag: &str| {
        let user = r#"{"type":"webData2","user":"0x0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e"}"#;
        let requests = [r#"{"type":"meta"}"#, r#"{"type":"allPerpMetas"}"#, user, r#"{"type":"meta","dex":"xyz"}"#];
        let (node, [meta, all, web, created]) = served(node, requests);
        let row = |name, flag| format!(r#"{{"szDecimals":2,"name":"{name}","maxLeverage":1,"marginTableId":1{flag}}}"#);
        let want = format!(r#"{{"universe":[{},{}],"collateralToken":0}}"#, row("BTC", ""), row("ETH", flag));
        assert_eq!(meta, want);
        // The created DEX has the IDs 10000 and 10001, and no halted market.
        assert!(!created.contains("isDelisted"), "{created}");
        assert_eq!(all, format!("[{want},{created}]"));
        assert!(web.contains(&format!(r#""meta":{want},"assetCtxs":[],"#)), "{web}");
        node
    };
    let (bytes, ms) = (vote(Vote::D("ETH")), START + 10);
    let mut node = check(node, "");
    install(&mut node, ms, &bytes);
    for i in 0..3 {
        assert_eq!(send(&mut node, ms + i, &[action(ms + i, &bytes)]).unwrap(), [Applied]);
        node = check(node, if i < 2 { "" } else { r#","isDelisted":true"# });
    }
    let node = check(home.reopen(node), r#","isDelisted":true"#);
    assert_eq!(node.ledgers.perps.halted, [1].into());
}

#[test]
fn a_block_is_refused_where_the_change_is_not_known() {
    let home = Home::new("l1-unknown");
    let mut node = engine(&home);
    list_btc(&mut node);
    // Trigger orders do not name their market here.
    node.ledgers.triggers.insert(TriggerOrder {
        oid: 7,
        user: OTHER,
        side: Side::Bid,
        limit_px: Px(10),
        sz: Sz(1),
        reduce_only: false,
        is_position_tpsl: false,
        trigger: TriggerCondition { is_market: false, trigger_px: Px(11), tpsl: Tpsl::Sl },
        timestamp: 1,
        cloid: None,
        peer_oid: None,
    });
    let (bytes, ms) = (vote(Vote::D("BTC")), START + 10);
    install(&mut node, ms, &bytes);
    for i in 0..2 {
        assert_eq!(send(&mut node, ms + i, &[action(ms + i, &bytes)]).unwrap(), [Applied]);
    }
    let before = node.ledgers.encode();
    assert!(send(&mut node, ms + 2, &[action(ms + 2, &bytes)]).is_err());
    assert_eq!(node.ledgers.encode(), before);
    node.ledgers.l1_votes = None;
    let bytes = vote(Vote::Q(OTHER, true));
    install(&mut node, ms + 2, &bytes);
    assert!(send(&mut node, ms + 2, &[action(ms + 2, &bytes)]).is_err());
}

#[test]
fn old_votes_leave_in_the_first_block_of_an_hour() {
    let home = Home::new("l1-prune");
    let mut node = engine(&home);
    node.ledgers.begin_block = BucketGuard::new(1);
    let (decided, open) = (vote(Vote::Q(OTHER, true)), vote(Vote::Q(OTHER, false)));
    poll(&mut node, START + 1_000, &decided);
    install(&mut node, START + 1_010, &open);
    send(&mut node, START + 1_010, &[action(START + 1_010, &open)]).unwrap();
    let kept = |node: &NodeEngine| {
        node.ledgers.l1_votes.as_ref().unwrap().tracked().map(|(_, done)| done).collect::<Vec<_>>()
    };
    // Both expire seven days after their first vote, a second into an hour.
    for (ms, expected) in [
        (7 * DAY, &[false, true][..]),
        (7 * DAY + 2_000, &[false, true]),
        (7 * DAY + HOUR, &[false]),
        (8 * DAY, &[false]),
        (8 * DAY + 2_000, &[false]),
        (8 * DAY + HOUR, &[]),
    ] {
        send(&mut node, START + ms, &[]).unwrap();
        assert_eq!(kept(&node), expected, "{ms}");
    }
    assert!(node.ledgers.restricted.contains(&OTHER));
    home.reopen(node);
}

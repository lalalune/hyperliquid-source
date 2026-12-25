//! Signed spotDeploy actions that store a record of a token or a deployer.
//! RE-004-i3908-spot-token-records.
use super::*;
use crate::http_server::{VaultSummaries, handle_info_request};
use crate::info_request;
use crate::l1_votes::L1Votes;
use crate::spot_deploy::TokenRecords;
use action_wire::user::nested::{SpotDeploy, TokenAnnotation};
use serde_json::{Value, json};
use std::sync::{Arc, RwLock};

const DAY_MS: u64 = 86_400_000;
const CONTRACT: Address = [0xc1; 20];

/// Token 1 is `OWNER`'s.
fn node(home: &Home) -> NodeEngine {
    let mut node = home.engine();
    market(&mut node).records = Some(TokenRecords::default());
    node
}

fn market(node: &mut NodeEngine) -> &mut crate::spot_deployment::SpotMarketInputs {
    node.ledgers.deployment.as_mut().unwrap().spot_market.as_mut().unwrap()
}

fn records(node: &NodeEngine) -> &TokenRecords {
    node.deployment().unwrap().spot_market.as_ref().unwrap().records.as_ref().unwrap()
}

fn deploy(node: &mut NodeEngine, user: Address, ms: u64, action: SpotDeploy<'_>, want: ActionResult) {
    apply(node, user, ms, spot_wire(action), want);
}

fn request(evm_extra_wei_decimals: i8) -> SpotDeploy<'static> {
    SpotDeploy::RequestEvmContract { token: 1, address: CONTRACT, evm_extra_wei_decimals }
}

fn annotate(category: &'static str) -> SpotDeploy<'static> {
    let annotation = TokenAnnotation {
        category,
        description: "Water",
        display_name: Some("Aqua"),
        keywords: vec!["wet"],
    };
    SpotDeploy::SetTokenAnnotation { token: 1, annotation }
}

fn refused(node: &mut NodeEngine, user: Address, ms: u64, action: SpotDeploy<'_>, why: &str) {
    let block = block(node, user, ms, &spot_wire(action));
    let before = node.ledgers.encode();
    let Err(EngineError::BlockActions(error)) = node.apply_block(block) else { panic!("{why}") };
    assert!(error.contains(why), "{error}");
    assert!(node.ledgers.encode() == before);
}

fn ask(node: &Arc<RwLock<NodeEngine>>, body: Value) -> String {
    let request = info_request::read(Some("application/json"), body.to_string().as_bytes()).unwrap();
    let local = std::net::Ipv4Addr::LOCALHOST.into();
    let (status, _, body) = handle_info_request(&request, local, node, &VaultSummaries::default());
    assert_eq!(status, 200, "{body}");
    body
}

#[test]
fn a_contract_is_requested_until_the_token_has_one() {
    let home = Home::new("evm-request");
    let mut node = node(&home);
    deploy(&mut node, OTHER, START, request(0), Rejected(0xef));
    deploy(&mut node, OWNER, START + 1, request(19), Rejected(0xee));
    deploy(&mut node, OWNER, START + 2, request(18), Applied);
    deploy(&mut node, OWNER, START + 3, request(-2), Applied);
    let mut node = home.reopen(node);
    assert_eq!(records(&node).evm_requests, [(1, (CONTRACT, -2))].into());
    market(&mut node).records.as_mut().unwrap().evm_contracts.insert(2, CONTRACT);
    deploy(&mut node, OWNER, START + 4, request(0), Rejected(0xee));
    assert_eq!(records(&node).evm_requests, [(1, (CONTRACT, -2))].into());

    market(&mut node).records = None;
    deploy(&mut node, OTHER, START + 5, request(0), Rejected(0xef));
    refused(&mut node, OWNER, START + 6, request(0), "token records are not known");
}

#[test]
fn an_annotation_changes_once_a_day_and_shows_in_the_replies() {
    let home = Home::new("annotation");
    let mut node = node(&home);
    deploy(&mut node, OWNER, START, annotate("sixteen letters!"), Rejected(0x158));
    deploy(&mut node, OWNER, START + 1, annotate("defi"), Applied);
    let mut node = home.reopen(node);
    deploy(&mut node, OWNER, START + DAY_MS, annotate("other"), Rejected(0xee));
    let one = json!({"type": "tokenAnnotation", "token": 1});
    let all = json!({"type": "tokenConciseAnnotations"});
    let node = Arc::new(RwLock::new(node));
    let full = r#"{"category":"defi","description":"Water","displayName":"Aqua","keywords":["wet"]}"#;
    let concise = r#"[[1,{"category":"defi","displayName":"Aqua","keywords":["wet"]}]]"#;
    assert_eq!(ask(&node, one.clone()), full);
    assert_eq!(ask(&node, json!({"type": "tokenAnnotation", "token": 2})), "null");
    assert_eq!(ask(&node, all.clone()), concise);
    // An outcome token shows none.
    market(&mut node.write().unwrap()).outcome_fixed.insert(1);
    assert_eq!((ask(&node, one.clone()), ask(&node, all)), ("null".into(), "[]".into()));
    market(&mut node.write().unwrap()).outcome_fixed.clear();
    deploy(&mut node.write().unwrap(), OWNER, START + 1 + DAY_MS, annotate("other"), Applied);
    assert!(ask(&node, one).starts_with(r#"{"category":"other","#));
}

#[test]
fn a_deployer_label_and_a_dex_name_exclude_each_other() {
    let home = Home::new("label");
    let mut node = node(&home);
    let label = |label| SpotDeploy::SetDeployerLabel { label };
    apply(&mut node, OWNER, START, register("xyz", "xyz:NEW", true), Applied);
    deploy(&mut node, OTHER, START + 1, label("abc"), Rejected(0xee)); // no token is theirs
    deploy(&mut node, OWNER, START + 2, label("xyz"), Rejected(0xee));
    assert!(records(&node).deployer_labels.is_empty());
    node.ledgers.deployment.as_mut().unwrap().inputs.names_38.insert("old".into());
    deploy(&mut node, OWNER, START + 3, label("old"), Rejected(0xee));
    refused(&mut node, OWNER, START + 4, label("abc"), "a deployer label without its deployer");
    node.ledgers.deployment.as_mut().unwrap().inputs.names_38.clear();
    deploy(&mut node, OWNER, START + 5, label("abc"), Applied);
    let mut node = home.reopen(node);
    assert_eq!(records(&node).deployer_labels, [(OWNER, "abc".to_string())].into());
    deploy(&mut node, OWNER, START + 6, label("abd"), Rejected(0xee));
}

#[test]
fn a_new_dex_may_not_take_a_deployer_label() {
    let home = Home::new("label-dex");
    let mut node = node(&home);
    deploy(&mut node, OWNER, START, SpotDeploy::SetDeployerLabel { label: "abc" }, Applied);
    let mut node = home.reopen(node);
    apply(&mut node, OWNER, START + 1, register("abc", "abc:NEW", true), Rejected(0xf0));
    apply(&mut node, OWNER, START + 2, register("abd", "abd:NEW", true), Applied);
}

/// The freeze sets were once behind the DEXes, where the section after them was read as theirs.
#[test]
fn a_checkpoint_keeps_the_records_beside_the_later_sections() {
    let home = Home::new("records-section");
    let mut node = node(&home);
    let ledgers = &mut node.ledgers;
    ledgers.disabled_nodes.validators = [[93; 20]].into();
    ledgers.l1_votes = Some(L1Votes::sample());
    for (frozen, known) in [(false, false), (true, false), (false, true), (true, true)] {
        let market = ledgers.deployment.as_mut().unwrap().spot_market.as_mut().unwrap();
        market.frozen = if frozen { [(1, [OTHER].into())].into() } else { Default::default() };
        market.records = known.then(|| TokenRecords { evm_requests_open: true, ..Default::default() });
        let (sets, records) = (market.frozen.clone(), market.records.clone());
        let form = crate::perp_deploy::Deployment::encode_tokens(ledgers.deployment.as_ref());
        assert_eq!(form[0], if known { 2 } else { u8::from(frozen) }); // 1: as before there were records
        let bytes = ledgers.encode();
        let back = Ledgers::decode(CHAIN, &bytes).unwrap();
        assert_eq!(back.encode(), bytes);
        let market = back.deployment.as_ref().unwrap().spot_market.as_ref().unwrap();
        assert_eq!((&market.frozen, &market.records), (&sets, &records));
        assert_eq!(back.disabled_nodes.validators, [[93; 20]].into());
    }
    let market = ledgers.deployment.as_mut().unwrap().spot_market.as_mut().unwrap();
    market.records.as_mut().unwrap().evm_contracts.insert(3, CONTRACT);
    let error = Ledgers::decode(CHAIN, &ledgers.encode()).err();
    assert_eq!(error.as_deref(), Some("spotDeploy record of an unknown token"));
}

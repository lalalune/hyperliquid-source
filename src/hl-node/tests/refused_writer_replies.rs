//! `/info` replies about state that only refused actions write, over loopback HTTP, and the
//! refusal of every one of those actions. Expected bodies come from #115 records:
//! `research/work-items/RE-012-i11361-refused-writer-replies` and
//! `research/work-items/RE-012-i11361-empty-reserve-replies`.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use action_wire::eip712::{AbstractionKind, ChainSelector};
use action_wire::user::nested::global::GlobalVote;
use action_wire::user::nested::outcome::ValidatorL1Vote;
use action_wire::user::nested::perp::{PerpAnnotation, PerpDeploy};
use action_wire::user::nested::{NestedAction, SpotDeploy, TokenAnnotation};
use action_wire::user::{BorrowLendOperation, ContainerMode, DataMode, L1Action, SignedAction, UserAction, UserSignedAction};
use clearinghouse::margin_user_state::MarginTier;
use exchange::perp_trade_limits::TradeTier;
use global_constants::ChainName;
use hl_node::block_actions::encode_payload;
use hl_node::engine::{NodeBlock, NodeEngine, format_hex_20};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::perp_ledger::PerpMarket;
use node115_consensus::verification_primitives;

const NOW: u64 = 1_700_000_000_000;
const REPLIES: &str =
    include_str!("../../../research/work-items/RE-012-i11361-refused-writer-replies/vectors.tsv");
const RESERVES: &str =
    include_str!("../../../research/work-items/RE-012-i11361-empty-reserve-replies/vectors.tsv");
const DEXS: &str = include_str!("../../../research/work-items/RE-015-i3921-dex-refusal-115/vectors.tsv");
const COINS: &str = include_str!("../../../research/work-items/RE-015-i3921-perp-annotation-115/vectors.tsv");

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-refused-writers-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn list_market(engine: &mut NodeEngine, name: &str) {
    engine.perps_mut().markets.push(PerpMarket {
        name: name.into(),
        sz_decimals: 2,
        margin_table: 5,
        oracle_px: 10_000,
        mark_px: 10_000,
    });
}

fn with_server(label: &str, markets: &[&str], check: impl FnOnce(&RwLock<NodeEngine>, &dyn Fn(&str) -> (u16, String))) {
    let dir = Dir::new(label);
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
    for market in markets {
        list_market(&mut engine, market);
    }
    let engine = Arc::new(RwLock::new(engine));
    let config = HttpServerConfig {
        bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::clone(&engine), config).unwrap();
    let ask = |body: &str| {
        let reply = http_post(server.local_addr(), "/info", body).unwrap();
        (reply.status_code, reply.body)
    };
    let root = engine.read().unwrap().abci_state_root();
    check(&engine, &ask);
    assert_eq!(engine.read().unwrap().abci_state_root(), root);
    server.stop();
}

fn user_signed(action: UserAction<'_>) -> Vec<u8> {
    let mut signature_chain_id_le = [0; 32];
    signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
    UserSignedAction { signature_chain_id_le, chain: ChainSelector::Testnet, action }
        .encode(ContainerMode::Map, DataMode::Binary)
        .unwrap()
}

#[test]
fn replies_match_the_node_115_records_of_untouched_state() {
    with_server("replies", &["BTC"], |_, ask| {
        // (request, #115 body for a user without a usage row and clear flags, or an empty map)
        let mut seen = Vec::new();
        for row in REPLIES.lines().skip(1) {
            let c: Vec<_> = row.split('\t').collect();
            let user = matches!(c[0], "userAbstraction" | "userDexAbstraction");
            if user && c[1..4] != ["-", "0", "0"] {
                continue;
            }
            let body = if user {
                format!(r#"{{"type":"{}","user":"{}"}}"#, c[0], format_hex_20(&[7; 20]))
            } else {
                format!(r#"{{"type":"{}"}}"#, c[0])
            };
            assert_eq!(ask(&body), (c[5].parse().unwrap(), c[6].to_owned()), "{row}");
            seen.push(c[0]);
        }
        assert_eq!(seen, ["userAbstraction", "userDexAbstraction", "validatorL1Votes", "validatorL1Votes"]);
        for (body, expected) in [
            (r#"{"type":"perpCategories"}"#, "[]"),
            (r#"{"type":"perpConciseAnnotations"}"#, "[]"),
            (r#"{"type":"tokenConciseAnnotations"}"#, "[]"),
            (r#"{"type":"tokenAnnotation","token":0}"#, "null"),
            (r#"{"type":"tokenAnnotation","token":18446744073709551615}"#, "null"),
        ] {
            assert_eq!(ask(body), (200, expected.to_owned()), "{body}");
        }
    });
}

#[test]
fn borrow_lend_replies_match_the_node_115_records_without_reserves() {
    with_server("reserves", &["BTC"], |_, ask| {
        let user = format_hex_20(&[7; 20]);
        let mut rows = 0;
        for row in RESERVES.lines().skip(1) {
            let c: Vec<_> = row.split('\t').collect();
            let body = match c[0] {
                "borrowLendReserveState" => {
                    let token = c[2].split(' ').nth(1).unwrap();
                    format!(r#"{{"type":"borrowLendReserveState","token":{token}}}"#)
                }
                "borrowLendUserState" => format!(r#"{{"type":"borrowLendUserState","user":"{user}"}}"#),
                name => format!(r#"{{"type":"{name}"}}"#),
            };
            assert_eq!(ask(&body), (c[4].parse().unwrap(), c[5].to_owned()), "{row}");
            rows += 1;
        }
        assert_eq!(rows, 14);
    });
}

#[test]
fn perp_annotation_refuses_the_coins_that_node_115_refuses() {
    // The three Main coins of the record. Its other DEXs do not exist here, so their coins
    // take the unknown-prefix error, which has the same reply.
    with_server("coins", &["BTC", "ETH", "SOL"], |_, ask| {
        let mut refused = 0;
        for row in COINS.lines().skip(1) {
            let c: Vec<_> = row.split('\t').collect();
            let expected = match (c[1].starts_with("Ok"), c[0].contains(':')) {
                (true, false) => (200, "null".to_owned()),
                _ => (500, "null".to_owned()),
            };
            if c[1].starts_with("Err") {
                assert_eq!((c[2], c[3]), ("500", "null"));
                refused += 1;
            }
            assert_eq!(ask(&format!(r#"{{"type":"perpAnnotation","coin":"{}"}}"#, c[0])), expected, "{row}");
        }
        assert_eq!(refused, 13);
    });
}

#[test]
fn unknown_dexs_and_absent_margin_tables_take_the_error_reply() {
    with_server("dexs", &["BTC"], |engine, ask| {
        let refusal = (500, "null".to_owned());
        let mut refused = 0;
        for row in DEXS.lines().skip(1) {
            let c: Vec<_> = row.split('\t').collect();
            let user = if c[0] == "meta" { String::new() } else { format!(r#","user":"{}""#, format_hex_20(&[7; 20])) };
            let reply = ask(&format!(r#"{{"type":"{}"{user},"dex":"{}"}}"#, c[0], c[2]));
            if c[2].is_empty() {
                assert_eq!(reply.0, 200, "{row}");
            } else {
                // abc and xyz exist in the record but not here.
                assert_eq!(reply, refusal, "{row}");
                refused += 1;
            }
        }
        assert_eq!(refused, 24);

        assert_eq!(ask(r#"{"type":"marginTable","id":49}"#).0, 200);
        assert_eq!(ask(r#"{"type":"marginTable","id":50}"#), refusal);
        assert_eq!(ask(r#"{"type":"marginTable","id":4294967295}"#), refusal);
        assert_eq!(ask(r#"{"type":"marginTable","id":1,"dex":"xyz"}"#), refusal);
        let _ = engine;
    });
}

#[test]
fn a_custom_margin_table_is_not_reported_as_absent() {
    let dir = Dir::new("table");
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
    list_market(&mut engine, "BTC");
    let margin = MarginTier { lower_bound: 0, max_leverage: 7, maintenance_deduction: 0 };
    engine.perps_mut().margin_tables.insert(50, vec![TradeTier { margin, cap: None }]);
    let config = HttpServerConfig {
        bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
    // Its description is not stored, so the engine still says what is missing.
    let reply = http_post(server.local_addr(), "/info", r#"{"type":"marginTable","id":50}"#).unwrap();
    assert_eq!(reply.status_code, 500);
    assert!(reply.body.contains("error"), "{}", reply.body);
    server.stop();
}

#[test]
fn every_writer_of_the_unserved_stores_is_refused() {
    let user = [7; 20];
    let nested = |action: NestedAction<'_>| action.encode(ContainerMode::Map).unwrap();
    let l1 = |action: L1Action<'_>| action.encode(ContainerMode::Map).unwrap();
    let vote = |action: GlobalVote<'_>| action.encode(ContainerMode::Map).unwrap();
    let writers = [
        ("borrowLend", l1(L1Action::Bole { operation: BorrowLendOperation::Supply, token: 0, amount: Some("1") })),
        ("VoteGlobalAction", vote(GlobalVote::DD_dp(true))),
        ("VoteGlobalAction", vote(GlobalVote::DD_du(true))),
        // `validatorL1Votes` lists the votes of a tracker, which this engine does not have.
        ("validatorL1Vote", nested(NestedAction::ValidatorL1Vote(ValidatorL1Vote::D("BTC")))),
        (
            "perpDeploy",
            nested(NestedAction::PerpDeploy(PerpDeploy::SetPerpAnnotation(PerpAnnotation {
                coin: "BTC",
                category: "c",
                description: "d",
                display_name: None,
                keywords: vec![],
            }))),
        ),
        (
            "spotDeploy",
            nested(NestedAction::SpotDeploy(SpotDeploy::SetTokenAnnotation {
                token: 0,
                annotation: TokenAnnotation { category: "c", description: "d", display_name: None, keywords: vec![] },
            })),
        ),
    ];
    let dir = Dir::new("writers");
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
    list_market(&mut engine, "BTC");
    let mut signature = [1; 65];
    signature[64] = 27;
    for (name, action) in &writers {
        let record =
            SignedAction { signature, vault_address: None, action, is_frontend: false, nonce: NOW, expires_after: None };
        let signer = record.recover_named_signer(ChainSelector::Testnet, &verification_primitives().curve).unwrap();
        engine.credit_spot_user_balance(signer, 0, 0).unwrap();
        let root = engine.abci_state_root();
        let block = NodeBlock {
            height: 1,
            round: 1,
            proposer_id: 0,
            tx_payload: encode_payload(NOW, &[record]).unwrap(),
            evm_kvs_writes: vec![],
        };
        let error = engine.apply_block(block).unwrap_err().to_string();
        assert_eq!(error, format!("block refused: action 0: {name} is not implemented"));
        assert_eq!((engine.latest_height(), engine.abci_state_root()), (0, root));
    }
}

/// The five callers of the class setter `0x2c767d0` stop where #115 writes no class
/// (RE-012-i11358-account-class-setter-admission): another account than the
/// signer's own is refused with `0xeb`, and every other case here refuses the block.
#[test]
fn the_class_setter_callers_write_no_class() {
    use hl_node::block_actions::ActionResult;
    let user = [7; 20];
    let l1 = |action: L1Action<'_>| action.encode(ContainerMode::Map).unwrap();
    let callers = [
        (l1(L1Action::AgentEnableDexAbstraction {}), Err("the deployers of the account are not known")),
        (
            l1(L1Action::AgentSetAbstraction { abstraction: AbstractionKind::UnifiedAccount }),
            Err("the deployers of the account are not known"),
        ),
        (l1(L1Action::AgentSetAbstraction { abstraction: AbstractionKind::Disabled }), Ok(0x181)),
        (user_signed(UserAction::UserDexAbstraction { user, enabled: true, nonce: NOW }), Ok(0xeb)),
        (user_signed(UserAction::UserPortfolioMargin { user, enabled: true, nonce: NOW }), Ok(0xeb)),
        (
            user_signed(UserAction::UserSetAbstraction { user, abstraction: AbstractionKind::UnifiedAccount, nonce: NOW }),
            Ok(0xeb),
        ),
    ];
    let mut signature = [1; 65];
    signature[64] = 27;
    for (index, (action, expected)) in callers.iter().enumerate() {
        let dir = Dir::new(&format!("class-setter-{index}"));
        let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
        list_market(&mut engine, "BTC");
        let record =
            SignedAction { signature, vault_address: None, action, is_frontend: false, nonce: NOW, expires_after: None };
        let signer = record.recover_named_signer(ChainSelector::Testnet, &verification_primitives().curve).unwrap();
        engine.credit_spot_user_balance(signer, 0, 0).unwrap();
        let root = engine.abci_state_root();
        let block = NodeBlock {
            height: 1,
            round: 1,
            proposer_id: 0,
            tx_payload: encode_payload(NOW, &[record]).unwrap(),
            evm_kvs_writes: vec![],
        };
        match expected {
            Err(reason) => {
                let error = engine.apply_block(block).unwrap_err().to_string();
                assert_eq!(error, format!("block refused: action 0: {reason}"), "{index}");
                assert_eq!((engine.latest_height(), engine.abci_state_root()), (0, root));
            }
            Ok(tag) => {
                engine.apply_block(block).unwrap();
                assert_eq!(engine.last_action_results(), [ActionResult::Rejected(*tag)], "{index}");
            }
        }
    }
}

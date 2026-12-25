//! `/info` loopback HTTP replies for `perpsAtOpenInterestCap` (Main),
//! `gossipPriorityAuctionStatus`, and `aqav2InterestHistory`, paired with refusal checks for
//! the `#115` writer actions (`VoteGlobalAction` word 30 / non-`G` and `ValidatorL1Vote`).
//! Evidence: `research/work-items/RE-012-i11361-oi-cap-and-auction-replies`.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use action_wire::eip712::ChainSelector;
use action_wire::user::nested::global::GlobalVote;
use action_wire::user::nested::outcome::ValidatorL1Vote;
use action_wire::user::nested::NestedAction;
use action_wire::user::{ContainerMode, SignedAction};
use global_constants::ChainName;
use hl_node::block_actions::encode_payload;
use hl_node::engine::{NodeBlock, NodeEngine};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::perp_ledger::PerpMarket;
use node115_consensus::verification_primitives;

const NOW: u64 = 1_700_000_000_000;
const VECTORS: &str =
    include_str!("../../../research/work-items/RE-012-i11361-oi-cap-and-auction-replies/vectors.tsv");

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-oi-cap-auction-{label}-{}", std::process::id()));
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

fn with_server(label: &str, markets: &[&str], check: impl FnOnce(&dyn Fn(&str) -> (u16, String))) {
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
    check(&ask);
    assert_eq!(engine.read().unwrap().abci_state_root(), root);
    server.stop();
}

#[test]
fn replies_match_interpreted_node_115_vectors() {
    let mut expected = std::collections::BTreeMap::new();
    for row in VECTORS.lines().skip(1) {
        let c: Vec<_> = row.split('\t').collect();
        expected.insert((c[0], c[1]), (c[2].parse::<u16>().unwrap(), c[3].to_owned()));
    }
    assert_eq!(expected.len(), 6);

    with_server("loaded", &["BTC", "ETH"], |ask| {
        let cap_want = expected[&("perpsAtOpenInterestCap", "main_empty_2_markets")].clone();
        assert_eq!(ask(r#"{"type":"perpsAtOpenInterestCap"}"#), cap_want);
        assert_eq!(ask(r#"{"type":"perpsAtOpenInterestCap","dex":""}"#), cap_want);
        // Unknown DEX names remain #115 500 null via refused_writers::refused.
        assert_eq!(ask(r#"{"type":"perpsAtOpenInterestCap","dex":"xyz"}"#), (500, "null".to_owned()));

        let auction_want = expected[&("gossipPriorityAuctionStatus", "untouched_none")].clone();
        assert_eq!(ask(r#"{"type":"gossipPriorityAuctionStatus"}"#), auction_want);

        let aqav2_want = expected[&("aqav2InterestHistory", "absent_token_none")].clone();
        for token in [0u64, 1, 99, u64::MAX] {
            let body = format!(r#"{{"type":"aqav2InterestHistory","token":{token}}}"#);
            assert_eq!(ask(&body), aqav2_want, "token={token}");
        }
    });
}

#[test]
fn main_oi_cap_without_markets_stays_state_not_loaded() {
    with_server("empty-markets", &[], |ask| {
        let (status, body) = ask(r#"{"type":"perpsAtOpenInterestCap"}"#);
        assert_eq!(status, 500);
        assert_eq!(body, r#"{"error":"perpsAtOpenInterestCap requires state that is not loaded"}"#);
        assert_eq!(ask(r#"{"type":"perpsAtOpenInterestCap","dex":"xyz"}"#), (500, "null".to_owned()));
        // Auction and AQAv2 do not require perp markets.
        assert_eq!(ask(r#"{"type":"gossipPriorityAuctionStatus"}"#), (200, "null".to_owned()));
        assert_eq!(ask(r#"{"type":"aqav2InterestHistory","token":0}"#), (200, "null".to_owned()));
    });
}

#[test]
fn writers_of_oi_cap_auction_and_aqav2_are_refused() {
    let vote = |action: GlobalVote<'_>| action.encode(ContainerMode::Map).unwrap();
    let nested = |action: NestedAction<'_>| action.encode(ContainerMode::Map).unwrap();
    let writers = [
        ("VoteGlobalAction", vote(GlobalVote::l(vec![0]))),
        ("VoteGlobalAction", vote(GlobalVote::DD_dp(true))),
        ("validatorL1Vote", nested(NestedAction::ValidatorL1Vote(ValidatorL1Vote::D("BTC")))),
    ];
    let dir = Dir::new("writers");
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
    list_market(&mut engine, "BTC");
    let mut signature = [1; 65];
    signature[64] = 27;
    for (name, action) in &writers {
        let record = SignedAction {
            signature,
            vault_address: None,
            action,
            is_frontend: false,
            nonce: NOW,
            expires_after: None,
        };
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

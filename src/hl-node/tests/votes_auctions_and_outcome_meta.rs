//! `/info` loopback HTTP replies for `votes`, `outcomeMeta`, `perpDeployAuctionStatus`,
//! `spotPairDeployAuctionStatus`, and `spotDeployState`, paired with refusal checks for
//! the `#115` writer actions (`VoteGlobalAction` and `outcomeDeploy`).
//! Evidence: `research/work-items/RE-012-i11361-votes-auctions-and-outcome-meta`.

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use action_wire::eip712::ChainSelector;
use action_wire::user::nested::global::GlobalVote;
use action_wire::user::nested::outcome::OutcomeOperation;
use action_wire::user::nested::NestedAction;
use action_wire::user::{ContainerMode, SignedAction};
use global_constants::ChainName;
use hl_node::block_actions::encode_payload;
use hl_node::engine::{NodeBlock, NodeEngine, format_hex_20};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::perp_ledger::PerpMarket;
use node115_consensus::verification_primitives;

const NOW: u64 = 1_700_000_000_000;
const VECTORS: &str =
    include_str!("../../../research/work-items/RE-012-i11361-votes-auctions-and-outcome-meta/vectors.tsv");

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-votes-auctions-{label}-{}", std::process::id()));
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
    let mut expected = BTreeMap::new();
    for row in VECTORS.lines().skip(1) {
        let c: Vec<_> = row.split('\t').collect();
        expected.insert((c[0], c[1]), (c[2].parse::<u16>().unwrap(), c[3].to_owned()));
    }
    assert_eq!(expected.len(), 9);

    for (label, markets) in [("empty", &[][..]), ("loaded", &["BTC", "ETH"][..])] {
        with_server(label, markets, |ask| {
            let votes_want = expected[&("votes", "empty_ring")].clone();
            assert_eq!(votes_want, expected[&("votes", "empty_btree")]);
            for byte in [0x01u8, 0x07, 0x5d] {
                let user = format_hex_20(&[byte; 20]);
                assert_eq!(ask(&format!(r#"{{"type":"votes","user":"{user}"}}"#)), votes_want);
            }

            let meta_want = expected[&("outcomeMeta", "untouched_default_fs_zero")].clone();
            assert_eq!(ask(r#"{"type":"outcomeMeta"}"#), meta_want);

            let perp_auc_want = expected[&("perpDeployAuctionStatus", "absent_none")].clone();
            assert_eq!(ask(r#"{"type":"perpDeployAuctionStatus"}"#), perp_auc_want);

            let spot_auc_want = expected[&("spotPairDeployAuctionStatus", "absent_none")].clone();
            assert_eq!(ask(r#"{"type":"spotPairDeployAuctionStatus"}"#), spot_auc_want);

            let deploy_want = expected[&("spotDeployState", "no_tokens_no_auction")].clone();
            assert_eq!(deploy_want, expected[&("spotDeployState", "native_token_no_deployer")]);
            assert_eq!(deploy_want, expected[&("spotDeployState", "other_deployer_token")]);
            for byte in [0x01u8, 0x07, 0x5d] {
                let user = format_hex_20(&[byte; 20]);
                assert_eq!(
                    ask(&format!(r#"{{"type":"spotDeployState","user":"{user}"}}"#)),
                    deploy_want
                );
            }
        });
    }
}

#[test]
fn writers_of_votes_auctions_and_outcome_meta_are_refused() {
    let vote = |action: GlobalVote<'_>| action.encode(ContainerMode::Map).unwrap();
    let nested = |action: NestedAction<'_>| action.encode(ContainerMode::Map).unwrap();
    let writers = [
        ("VoteGlobalAction", vote(GlobalVote::DD_dp(true))),
        ("VoteGlobalAction", vote(GlobalVote::LL(OutcomeOperation::SetSubDeployers(vec![])))),
        (
            "outcomeDeploy",
            nested(NestedAction::OutcomeDeploy {
                venue: "abc",
                operation: OutcomeOperation::SetSubDeployers(vec![]),
            }),
        ),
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
        let signer = record
            .recover_named_signer(ChainSelector::Testnet, &verification_primitives().curve)
            .unwrap();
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

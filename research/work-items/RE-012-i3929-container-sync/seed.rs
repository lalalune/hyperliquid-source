//! Write two data directories for `acceptance.sh`: a seed whose block 2 holds
//! a signed cancel, and a follower that has only the checkpoint of block 1.
//! Build as `src/hl-node/examples/seed.rs`.
use std::{env, fs, path::Path};

use action_wire::eip712::ChainSelector;
use action_wire::user::orders::{Cancel, OrderAction};
use action_wire::user::{ContainerMode, SignedAction};
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{NodeBlock, NodeEngine, format_hex_20};
use node115_assets::pdi::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_consensus::verification_primitives;
use node115_orderbook::matching::{InsertOrderRequest, UnboundedRiskOracle};
use node115_orderbook::tif_name_codec::Tif;

const NOW: u64 = 1_735_689_600_000;

fn block(height: u64, tx_payload: Vec<u8>) -> NodeBlock {
    let evm_kvs_writes = vec![(height.to_le_bytes().to_vec(), vec![1])];
    NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes }
}

fn main() {
    let out = env::args().nth(1).expect("output directory");
    let (seed, node) = (Path::new(&out).join("seed"), Path::new(&out).join("node"));
    let body = OrderAction::Cancel { cancels: vec![Cancel { asset: 7, oid: 1 }], f: false }
        .encode(ContainerMode::Map)
        .unwrap();
    // No private key: any well-formed signature recovers to some address,
    // and that address is given the orders.
    let mut signature = [1; 65];
    signature[64] = 27;
    let action = SignedAction {
        signature,
        vault_address: None,
        action: &body,
        is_frontend: false,
        nonce: NOW,
        expires_after: None,
    };
    let curve = verification_primitives().curve;
    let user = action.recover_named_signer(ChainSelector::Testnet, &curve).unwrap();

    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &seed).unwrap();
    // Only an account may sign.
    engine.credit_spot_user_balance(user, 0, 0).unwrap();
    for oid in [1, 2] {
        let request = InsertOrderRequest {
            builder: None,
            oid,
            user,
            side: Side::Bid,
            limit_px: Px(100),
            sz: Sz(5),
            tif: Tif::Gtc,
            reduce_only: false,
            timestamp: 1,
            cloid: None,
        };
        let mut risk = UnboundedRiskOracle::default();
        engine.books_mut().insert_order(7, request, &mut risk, &mut NoopOverflowSink).unwrap();
    }
    engine.apply_block(block(1, vec![1])).unwrap();
    let checkpoint = engine.persist_checkpoint().unwrap();
    let copy = node.join("checkpoint").join(checkpoint.file_name().unwrap());
    fs::create_dir_all(&copy).unwrap();
    for file in fs::read_dir(&checkpoint).unwrap().map(Result::unwrap) {
        fs::copy(file.path(), copy.join(file.file_name())).unwrap();
    }
    println!("user={}", format_hex_20(&user));
    println!("root1={}", engine.abci_state_root_hex());
    engine.apply_block(block(2, encode_payload(NOW, &[action]).unwrap())).unwrap();
    assert_eq!(engine.last_action_results(), [ActionResult::Cancelled(vec![Ok(1)])]);
    engine.persist_checkpoint().unwrap();
    println!("root2={}", engine.abci_state_root_hex());
}

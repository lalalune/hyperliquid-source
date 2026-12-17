//! Write two data directories for `acceptance.sh`: a seed with a trade in block
//! 2 and a payment of funding in block 4, and a follower that has only the
//! checkpoint of block 1. Build as `src/hl-node/examples/seed.rs`.
use std::{env, fs, path::Path};

use action_wire::eip712::ChainSelector;
use action_wire::user::orders::{Grouping, Order, OrderAction, OrderType, Quantity, TimeInForce};
use action_wire::user::{ContainerMode, SignedAction};
use clearinghouse::margin_user_state::MarginTier;
use exchange::perp_trade_limits::TradeTier;
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::clearinghouse_state;
use hl_node::engine::{NodeBlock, NodeEngine, format_hex_20};
use hl_node::funding::Funding;
use hl_node::perp_ledger::PerpMarket;
use hl_node::trades::{TradeTerms, Trading};
use node115_base::bucket_guard::BucketGuard;
use node115_consensus::verification_primitives;

/// The start of an hour.
const NOW: u64 = 1_735_689_600_000;
const HOUR: u64 = 3_600_000;

/// No private key: any well-formed signature recovers to some address, and that
/// address gets 10 USD.
fn signed(body: &[u8], nonce: u64) -> SignedAction<'_> {
    let mut signature = [1; 65];
    signature[64] = 27;
    SignedAction { signature, vault_address: None, action: body, is_frontend: false, nonce, expires_after: None }
}

/// 1,000 lots at 10,000 are 10 USD.
fn order((is_buy, price, lots): (bool, u64, u64)) -> Order {
    Order {
        asset: 0,
        is_buy,
        price: Quantity::from_atoms(price * 10_000).unwrap(),
        size: Quantity::from_atoms(lots * 1_000_000).unwrap(),
        reduce_only: false,
        order_type: OrderType::Limit(TimeInForce::Gtc),
        cloid: None,
    }
}

fn main() {
    let out = env::args().nth(1).expect("output directory");
    let (seed, node) = (Path::new(&out).join("seed"), Path::new(&out).join("node"));
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &seed).unwrap();

    let orders = [
        vec![(false, 10_000, 3_000)],
        // Takes a part of the offer, and rests below it.
        vec![(true, 10_000, 2_000), (true, 9_800, 1_200)],
        // The book is sampled first, with both sides.
        vec![(true, 9_000, 2_000)],
        // Funding is paid first.
        vec![(true, 9_100, 2_000)],
    ];
    let bodies = orders.map(|rows| {
        let orders = rows.into_iter().map(order).collect();
        OrderAction::Order { orders, grouping: Grouping::Na, builder: None }.encode(ContainerMode::Map).unwrap()
    });
    let times = [NOW, NOW + 1_000, NOW + 2_000, NOW + HOUR];
    let curve = verification_primitives().curve;
    let signer = |i: usize| signed(&bodies[i], times[i]).recover_named_signer(ChainSelector::Testnet, &curve);
    let users = [0, 1, 2, 3].map(|i| signer(i).unwrap());
    {
        let mut perps = engine.perps_mut();
        let name = "ABC".into();
        // The oracle price differs from the mark price.
        perps.markets.push(PerpMarket { name, sz_decimals: 2, margin_table: 50, oracle_px: 9_700, mark_px: 9_900 });
        let margin = MarginTier { lower_bound: 0, max_leverage: 10, maintenance_deduction: 0 };
        perps.margin_tables.insert(50, vec![TradeTier { margin, cap: None }]);
        perps.price_band = 0.25;
        perps.next_order_id = 100;
        perps.balances = users.map(|user| (user, 10_000_000)).into();
        let terms = TradeTerms {
            fee_rates: [0.0005, 0.0001],
            quote_price: 1.0,
            fee_shares: vec![],
            fee_remainder: [9; 20],
            max_withdraw_leverage: 10,
        };
        let mut trading = Trading::new(terms, BucketGuard::new(1_000), BucketGuard::new(HOUR));
        trading.funding = Some(Funding::new(BucketGuard::new(1_000), 1_000_000, false, 0.0005));
        perps.trading = Some(trading);
    }
    for height in 1..=4 {
        let i = height as usize - 1;
        let tx_payload = encode_payload(times[i], &[signed(&bodies[i], times[i])]).unwrap();
        engine.apply_block(NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] }).unwrap();
        let results = engine.last_action_results();
        assert!(matches!(results, [ActionResult::Placed(rows)] if rows.iter().all(Result::is_ok)), "{results:?}");
        let checkpoint = engine.persist_checkpoint().unwrap();
        if height == 1 {
            let copy = node.join("checkpoint").join(checkpoint.file_name().unwrap());
            fs::create_dir_all(&copy).unwrap();
            for file in fs::read_dir(&checkpoint).unwrap().map(Result::unwrap) {
                fs::copy(file.path(), copy.join(file.file_name())).unwrap();
            }
        }
        // What the node has to say about the buyer, by the same source in a native build.
        let state = clearinghouse_state::json(engine.perps(), &users[1], "", times[i]).unwrap();
        fs::write(Path::new(&out).join(format!("state{height}.json")), state + "\n").unwrap();
        fs::write(Path::new(&out).join(format!("root{height}")), engine.abci_state_root_hex() + "\n").unwrap();
    }
    fs::write(Path::new(&out).join("user"), format_hex_20(&users[1]) + "\n").unwrap();
}

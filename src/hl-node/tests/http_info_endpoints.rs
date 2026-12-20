//! End-to-end HTTP `POST /info` integration tests for `NodeEngine`-backed
//! endpoints wired in `src/hl-node/src/http_server.rs` using `#115`-verified
//! `info-api` writers:
//! - `activeAssetData` (default leverage clamp, live signed `updateLeverage`,
//!   resting GTC `order`/`cancel` asymmetry, crossing trades opening cross and
//!   isolated positions, `updateIsolatedMargin`, `InitialCapped` margin
//!   requirement on isolated flat assets, custom tier caps, zero/sentinel
//!   masking, escaped coin names, >100-byte coin & cross-position mark-price
//!   fail-closed guards, error contracts, restore)
//! - Upgraded `#115` `info-api` writer paths (`userRole`, `exchangeStatus`,
//!   `meta`, `allPerpMetas`, `marginTable`, `extraAgents`, `perpDexs`).

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use action_wire::eip712::ChainSelector;
use action_wire::user::orders::{
    Cancel, Grouping, Order, OrderAction, OrderType, Quantity, TimeInForce,
};
use action_wire::user::{ContainerMode, DataMode, L1Action, SignedAction, UserAction, UserSignedAction};
use action_wire::{Address, keccak256, rmp_signable};
use clearinghouse::margin_user_state::MarginTier;
use exchange::perp_trade_limits::TradeTier;
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{NodeBlock, NodeEngine, format_hex_20};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::perp_ledger::PerpMarket;
use hl_node::trades::{TradeTerms, Trading};
use node115_base::bucket_guard::BucketGuard;
use secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
use serde_json::Value;

const NOW: u64 = 1_735_689_600_000;
const HOUR: u64 = 3_600_000;
const FEES: Address = [0x99; 20];
const SENTINEL_USER: Address = [
    0x4f, 0xae, 0xc9, 0x3f, 0xf9, 0x8a, 0xb5, 0x8b, 0xac, 0xb9, 0x3d, 0xda, 0x55, 0x0b, 0xcb,
    0x82, 0x94, 0xe5, 0x90, 0xee,
];

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-http-info-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn open(&self) -> NodeEngine {
        NodeEngine::open_or_restore(ChainName::Testnet, &self.0).unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Wallet {
    secret: SecretKey,
    address: Address,
}

impl Wallet {
    fn from_seed(seed: u8) -> Self {
        let secret = SecretKey::from_slice(&[seed; 32]).unwrap();
        let secp = Secp256k1::new();
        let uncompressed = PublicKey::from_secret_key(&secp, &secret).serialize_uncompressed();
        let hash = keccak256(&uncompressed[1..]);
        let mut address = [0u8; 20];
        address.copy_from_slice(&hash[12..]);
        Self { secret, address }
    }

    fn sign_digest(&self, digest: [u8; 32]) -> [u8; 65] {
        let secp = Secp256k1::new();
        let msg = Message::from_digest(digest);
        let (rec_id, compact) = secp.sign_ecdsa_recoverable(&msg, &self.secret).serialize_compact();
        let mut sig = [0u8; 65];
        sig[..32].copy_from_slice(&compact[..32]);
        sig[..32].reverse();
        sig[32..64].copy_from_slice(&compact[32..64]);
        sig[32..64].reverse();
        sig[64] = rec_id.to_i32() as u8 + 27;
        sig
    }

    fn sign_l1<'a>(&self, action: &'a [u8], nonce: u64) -> SignedAction<'a> {
        let digest = rmp_signable::signing_digest(ChainSelector::Testnet, action, nonce, None, None);
        SignedAction {
            signature: self.sign_digest(digest),
            vault_address: None,
            action,
            is_frontend: false,
            nonce,
            expires_after: None,
        }
    }

    fn sign_user<'a>(&self, ua: &UserSignedAction<'_>, wire: &'a [u8]) -> SignedAction<'a> {
        let digest = ua.signing_digest(None);
        SignedAction {
            signature: self.sign_digest(digest),
            vault_address: None,
            action: wire,
            is_frontend: false,
            nonce: ua.action.nonce(),
            expires_after: None,
        }
    }
}

fn start_server(engine: Arc<RwLock<NodeEngine>>) -> LocalHttpServer {
    LocalHttpServer::start(
        engine,
        HttpServerConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            serve_info: true,
            serve_evm_rpc: false,
        },
    )
    .unwrap()
}

fn apply_block(engine: &mut NodeEngine, time_ms: u64, records: &[SignedAction<'_>]) -> Vec<ActionResult> {
    let height = engine.latest_height() + 1;
    let tx_payload = encode_payload(time_ms, records).unwrap();
    engine
        .apply_block(NodeBlock {
            height,
            round: height,
            proposer_id: 0,
            tx_payload,
            evm_kvs_writes: vec![],
        })
        .unwrap();
    engine.last_action_results().to_vec()
}

fn limit_order(asset: u32, is_buy: bool, price: u64, lots: u64) -> Order {
    Order {
        asset,
        is_buy,
        price: Quantity::from_atoms(price * 10_000).unwrap(),
        size: Quantity::from_atoms(lots * 1_000_000).unwrap(),
        reduce_only: false,
        order_type: OrderType::Limit(TimeInForce::Gtc),
        cloid: None,
    }
}

fn encode_orders(orders: Vec<Order>) -> Vec<u8> {
    OrderAction::Order { orders, grouping: Grouping::Na, builder: None }
        .encode(ContainerMode::Map)
        .unwrap()
}

#[test]
fn active_asset_data_initial_capped_on_flat_isolated_and_other_market_overflow_guard() {
    let dir = Dir::new("active-asset-capped");
    let alice = Wallet::from_seed(0x51);
    let bob = Wallet::from_seed(0x52);
    let bystander = Wallet::from_seed(0x53);

    let mut engine = dir.open();
    {
        let mut perps = engine.perps_mut();
        // Market 0 (BTC) & Market 1 (ETH): both 20x built-in at 1.0 USD.
        // max_withdraw_leverage = 10 so a 20x cross ETH position is capped at 10x under InitialCapped.
        for name in ["BTC", "ETH"] {
            perps.markets.push(PerpMarket {
                name: name.into(),
                sz_decimals: 2,
                margin_table: 20,
                oracle_px: 10_000,
                mark_px: 10_000,
            });
        }
        // `with_exchange` during block execution reads `margin_tables` directly.
        perps.margin_tables.insert(
            20,
            vec![TradeTier {
                margin: MarginTier { lower_bound: 0, max_leverage: 20, maintenance_deduction: 0 },
                cap: None,
            }],
        );
        perps.price_band = 0.25;
        perps.next_order_id = 100;
        perps.balances.insert(alice.address, 20_000_000); // 20 USD
        perps.balances.insert(bob.address, 50_000_000); // 50 USD
        perps.balances.insert(bystander.address, 10_000_000); // 10 USD
        let terms = TradeTerms {
            fee_rates: [0.0, 0.0],
            quote_price: 1.0,
            fee_shares: Vec::new(),
            fee_remainder: FEES,
            max_withdraw_leverage: 10,
        };
        perps.trading = Some(Trading::new(terms, BucketGuard::new(1_000), BucketGuard::new(HOUR)));
    }

    // Alice opens a real 20x cross long of 2,000 lots (20.0 ETH @ 1.0 USD = 20 USD notional)
    // and selects cross 5x on flat BTC (`szi == 0`).
    let eth_20x = L1Action::UpdateUserLeverage { asset: 1, is_cross: true, leverage: 20 }
        .encode(ContainerMode::Map)
        .unwrap();
    let btc_cross_5x = L1Action::UpdateUserLeverage { asset: 0, is_cross: true, leverage: 5 }
        .encode(ContainerMode::Map)
        .unwrap();
    let alice_eth_bid = encode_orders(vec![limit_order(1, true, 10_000, 2_000)]);
    let bob_eth_ask = encode_orders(vec![limit_order(1, false, 10_000, 2_000)]);
    let res = apply_block(
        &mut engine,
        NOW,
        &[
            alice.sign_l1(&eth_20x, NOW),
            alice.sign_l1(&btc_cross_5x, NOW + 1),
            alice.sign_l1(&alice_eth_bid, NOW + 2),
            bob.sign_l1(&bob_eth_ask, NOW + 3),
        ],
    );
    assert_eq!(
        res,
        [
            ActionResult::Applied,
            ActionResult::Applied,
            ActionResult::Placed(vec![Ok(100)]),
            ActionResult::Placed(vec![Ok(101)]),
        ]
    );

    let engine = Arc::new(RwLock::new(engine));
    let server = start_server(Arc::clone(&engine));
    let send_active = |user: Address, coin: &str| {
        let body = serde_json::json!({
            "type": "activeAssetData",
            "user": format_hex_20(&user),
            "coin": coin,
        })
        .to_string();
        http_post(server.local_addr(), "/info", &body).unwrap()
    };

    // BTC is cross 5x (`szi == 0`): uses `MarginRequirement::Initial` -> ETH requires 20 / 20 = 1 USD,
    // leaving 19.0 USD available (19.0 * 5 = 95.0 BTC).
    let cross_resp = send_active(alice.address, "BTC");
    assert_eq!(cross_resp.status_code, 200, "{}", cross_resp.body);
    let cross_json: Value = serde_json::from_str(&cross_resp.body).unwrap();
    assert_eq!(cross_json["leverage"], serde_json::json!({"type": "cross", "value": 5}));
    assert_eq!(cross_json["availableToTrade"], serde_json::json!(["19.0", "19.0"]));
    assert_eq!(cross_json["maxTradeSzs"], serde_json::json!(["95.0", "95.0"]));

    // Switch flat BTC to isolated 5x -> `#115` `0x2ed5e37` uses `MarginRequirement::InitialCapped`
    // (`max_withdraw_leverage = 10`): ETH requires 20 / min(20, 10) = 2 USD, leaving 18.0 USD (90.0 BTC).
    let btc_iso_5x = L1Action::UpdateUserLeverage { asset: 0, is_cross: false, leverage: 5 }
        .encode(ContainerMode::Map)
        .unwrap();
    let res = apply_block(&mut engine.write().unwrap(), NOW + 1_000, &[alice.sign_l1(&btc_iso_5x, NOW + 4)]);
    assert_eq!(res, [ActionResult::Applied]);

    let iso_resp = send_active(alice.address, "BTC");
    assert_eq!(iso_resp.status_code, 200, "{}", iso_resp.body);
    let iso_json: Value = serde_json::from_str(&iso_resp.body).unwrap();
    assert_eq!(
        iso_json["leverage"],
        serde_json::json!({"type": "isolated", "value": 5, "rawUsd": "0.0"})
    );
    assert_eq!(iso_json["availableToTrade"], serde_json::json!(["18.0", "18.0"]));
    assert_eq!(iso_json["maxTradeSzs"], serde_json::json!(["90.0", "90.0"]));

    // Corrupting ETH's `mark_px` to `u64::MAX` must fail closed (HTTP 500) for Alice (who holds
    // an open cross ETH position) rather than coercing ETH's mark price to 0, while bystander
    // (no ETH position) still receives HTTP 200 on BTC.
    engine.write().unwrap().perps_mut().markets[1].mark_px = u64::MAX;
    let root = engine.read().unwrap().abci_state_root();
    assert_eq!(send_active(alice.address, "BTC").status_code, 500);
    assert_eq!(send_active(bystander.address, "BTC").status_code, 200);
    assert_eq!(engine.read().unwrap().abci_state_root(), root);
    server.stop();
}

#[test]
fn active_asset_data_tracks_leverage_resting_orders_trades_and_isolated_margin() {
    let dir = Dir::new("active-asset-live");
    let alice = Wallet::from_seed(0x11);
    let bob = Wallet::from_seed(0x22);

    let mut engine = dir.open();
    // Market 0: "BTC" (custom margin table 50 with 20x max leverage and 100 USD tier cap at 20x,
    // plus a second 10x tier with no cap); mark_px = 10_000 (1.0 USD at sz_decimals = 2).
    // Market 1: "ETH" (built-in margin table 40 -> default leverage clamps to 20x).
    {
        let mut perps = engine.perps_mut();
        perps.markets.push(PerpMarket {
            name: "BTC".into(),
            sz_decimals: 2,
            margin_table: 50,
            oracle_px: 10_000,
            mark_px: 10_000,
        });
        perps.markets.push(PerpMarket {
            name: "ETH".into(),
            sz_decimals: 2,
            margin_table: 40,
            oracle_px: 20_000,
            mark_px: 20_000,
        });
        perps.margin_tables.insert(
            50,
            vec![
                TradeTier {
                    margin: MarginTier { lower_bound: 0, max_leverage: 20, maintenance_deduction: 0 },
                    cap: Some(50_000_000), // 50 USD notional cap when leverage > 10
                },
                TradeTier {
                    margin: MarginTier {
                        lower_bound: 50_000_000,
                        max_leverage: 10,
                        maintenance_deduction: 2_500_000,
                    },
                    cap: None,
                },
            ],
        );
        perps.price_band = 0.25;
        perps.next_order_id = 100;
        perps.balances.insert(alice.address, 20_000_000); // 20 USD
        perps.balances.insert(bob.address, 50_000_000); // 50 USD
        // Zero fees so post-trade numbers are exact and easy to verify.
        let terms = TradeTerms {
            fee_rates: [0.0, 0.0],
            quote_price: 1.0,
            fee_shares: Vec::new(),
            fee_remainder: FEES,
            max_withdraw_leverage: 10,
        };
        perps.trading = Some(Trading::new(terms, BucketGuard::new(1_000), BucketGuard::new(HOUR)));
    }

    let engine = Arc::new(RwLock::new(engine));
    let server = start_server(Arc::clone(&engine));
    let query = |user: Address, coin: &str| -> Value {
        let body = serde_json::json!({
            "type": "activeAssetData",
            "user": format_hex_20(&user),
            "coin": coin,
        })
        .to_string();
        let resp = http_post(server.local_addr(), "/info", &body).unwrap();
        assert_eq!(resp.status_code, 200, "{body}: {}", resp.body);
        serde_json::from_str(&resp.body).unwrap()
    };

    // 1. Initial state before any user actions:
    //    - ETH uses built-in table 40 -> default leverage clamps at 20x.
    //      20 USD * 20x / 2.0 USD = 200.0 ETH.
    let eth0 = query(alice.address, "ETH");
    assert_eq!(eth0["user"], format_hex_20(&alice.address));
    assert_eq!(eth0["coin"], "ETH");
    assert_eq!(eth0["leverage"], serde_json::json!({"type": "cross", "value": 20}));
    assert_eq!(eth0["markPx"], "2.0");
    assert_eq!(eth0["maxTradeSzs"], serde_json::json!(["200.0", "200.0"]));
    assert_eq!(eth0["availableToTrade"], serde_json::json!(["20.0", "20.0"]));

    //    - BTC uses table 50 -> default leverage 20x hits tier 0 cap of 50 USD (= 50.0 BTC),
    //      while availableToTrade remains full 20.0 USD on both sides.
    let btc0 = query(alice.address, "BTC");
    assert_eq!(btc0["leverage"], serde_json::json!({"type": "cross", "value": 20}));
    assert_eq!(btc0["markPx"], "1.0");
    assert_eq!(btc0["maxTradeSzs"], serde_json::json!(["50.0", "50.0"]));
    assert_eq!(btc0["availableToTrade"], serde_json::json!(["20.0", "20.0"]));

    // 2. Signed `updateLeverage`: Alice selects cross 10x on BTC (uncapped tier 1!).
    let lev_10x = L1Action::UpdateUserLeverage { asset: 0, is_cross: true, leverage: 10 }
        .encode(ContainerMode::Map)
        .unwrap();
    let res = apply_block(&mut engine.write().unwrap(), NOW, &[alice.sign_l1(&lev_10x, NOW)]);
    assert_eq!(res, [ActionResult::Applied]);

    let btc1 = query(alice.address, "BTC");
    assert_eq!(btc1["leverage"], serde_json::json!({"type": "cross", "value": 10}));
    // 20 USD * 10x / 1.0 USD = 200.0 BTC (no tier cap at 10x).
    assert_eq!(btc1["maxTradeSzs"], serde_json::json!(["200.0", "200.0"]));
    assert_eq!(btc1["availableToTrade"], serde_json::json!(["20.0", "20.0"]));

    // 3. Signed GTC resting BUY order (1,000 lots = 10.0 BTC at 1.0 USD -> holds 1.0 USD margin on Buy):
    //    Buy side deducts 1.0 USD (19.0 USD -> 190.0 BTC); Sell side has 0 open-order debit (20.0 USD -> 200.0 BTC).
    let bid_wire = encode_orders(vec![limit_order(0, true, 10_000, 1_000)]);
    let res = apply_block(&mut engine.write().unwrap(), NOW + 1_000, &[alice.sign_l1(&bid_wire, NOW + 1)]);
    assert_eq!(res, [ActionResult::Placed(vec![Ok(100)])]);

    let btc2 = query(alice.address, "BTC");
    assert_eq!(btc2["maxTradeSzs"], serde_json::json!(["190.0", "200.0"]));
    assert_eq!(btc2["availableToTrade"], serde_json::json!(["19.0", "20.0"]));

    // 4. Signed cancel releases the resting order margin -> symmetric 200.0 / 20.0 again.
    let cancel_wire = OrderAction::Cancel { cancels: vec![Cancel { asset: 0, oid: 100 }], f: false }
        .encode(ContainerMode::Map)
        .unwrap();
    let res = apply_block(&mut engine.write().unwrap(), NOW + 2_000, &[alice.sign_l1(&cancel_wire, NOW + 2)]);
    assert_eq!(res, [ActionResult::Cancelled(vec![Ok(100)])]);

    let btc3 = query(alice.address, "BTC");
    assert_eq!(btc3["maxTradeSzs"], serde_json::json!(["200.0", "200.0"]));
    assert_eq!(btc3["availableToTrade"], serde_json::json!(["20.0", "20.0"]));

    // 5. Alice switches to isolated 4x on BTC, places resting buy 1,000 lots (10.0 BTC at 1.0 USD),
    //    Bob crosses with sell 1,000 lots -> Alice holds isolated long +10.0 BTC (rawUsd = -7.5 USD,
    //    margin = 2.5 USD, remaining cross cash = 17.5 USD).
    let lev_iso = L1Action::UpdateUserLeverage { asset: 0, is_cross: false, leverage: 4 }
        .encode(ContainerMode::Map)
        .unwrap();
    let alice_bid = encode_orders(vec![limit_order(0, true, 10_000, 1_000)]);
    let bob_ask = encode_orders(vec![limit_order(0, false, 10_000, 1_000)]);
    let res = apply_block(
        &mut engine.write().unwrap(),
        NOW + 3_000,
        &[
            alice.sign_l1(&lev_iso, NOW + 3),
            alice.sign_l1(&alice_bid, NOW + 4),
            bob.sign_l1(&bob_ask, NOW + 5),
        ],
    );
    assert_eq!(
        res,
        [
            ActionResult::Applied,
            ActionResult::Placed(vec![Ok(101)]),
            ActionResult::Placed(vec![Ok(102)]),
        ]
    );

    let btc_iso = query(alice.address, "BTC");
    assert_eq!(
        btc_iso["leverage"],
        serde_json::json!({"type": "isolated", "value": 4, "rawUsd": "-7.5"})
    );
    // Buy: 17.5 USD cross * 4x / 1.0 = 70.0 BTC (avail = 17.5 USD).
    // Sell: close 10.0 BTC releases 2.5 USD + 17.5 USD cross = 20.0 USD * 4x = 80.0 BTC -> total 90.0 BTC (avail = 22.5 USD).
    assert_eq!(btc_iso["maxTradeSzs"], serde_json::json!(["70.0", "90.0"]));
    assert_eq!(btc_iso["availableToTrade"], serde_json::json!(["17.5", "22.5"]));

    // 6. Signed `updateIsolatedMargin`: Alice adds +2.5 USD into her isolated BTC position
    //    -> rawUsd changes from -7.5 to -5.0, cross cash drops from 17.5 to 15.0.
    let add_margin = L1Action::UpdateIsolatedMargin {
        asset: 0,
        is_buy: true,
        ntli: 2_500_000,
    }
    .encode(ContainerMode::Map)
    .unwrap();
    let res = apply_block(&mut engine.write().unwrap(), NOW + 4_000, &[alice.sign_l1(&add_margin, NOW + 6)]);
    assert_eq!(res, [ActionResult::Applied]);

    let btc_iso2 = query(alice.address, "BTC");
    assert_eq!(
        btc_iso2["leverage"],
        serde_json::json!({"type": "isolated", "value": 4, "rawUsd": "-5.0"})
    );
    // Buy: 15.0 USD cross * 4x = 60.0 BTC (avail = 15.0 USD).
    // Sell: close 10.0 BTC releases 5.0 USD + 15.0 USD cross = 20.0 USD * 4x = 80.0 BTC -> total 90.0 BTC (avail = 22.5 USD).
    assert_eq!(btc_iso2["maxTradeSzs"], serde_json::json!(["60.0", "90.0"]));
    assert_eq!(btc_iso2["availableToTrade"], serde_json::json!(["15.0", "22.5"]));

    // 7. Persist checkpoint, restart, verify exact same `activeAssetData` reply & unchanged state root.
    let persisted_root = {
        let eng = engine.write().unwrap();
        eng.persist_checkpoint().unwrap();
        eng.abci_state_root()
    };
    server.stop();
    drop(engine);

    let restored = Arc::new(RwLock::new(dir.open()));
    assert_eq!(restored.read().unwrap().abci_state_root(), persisted_root);
    let server2 = start_server(Arc::clone(&restored));
    let body = serde_json::json!({
        "type": "activeAssetData",
        "user": format_hex_20(&alice.address),
        "coin": "BTC",
    })
    .to_string();
    let reply = http_post(server2.local_addr(), "/info", &body).unwrap();
    assert_eq!(reply.status_code, 200);
    assert_eq!(serde_json::from_str::<Value>(&reply.body).unwrap(), btc_iso2);
    assert_eq!(restored.read().unwrap().abci_state_root(), persisted_root);
    server2.stop();
}

#[test]
fn active_asset_data_masking_escaping_and_error_contracts() {
    let dir = Dir::new("active-asset-errors");
    let engine = Arc::new(RwLock::new(dir.open()));
    let server = start_server(Arc::clone(&engine));
    let send = |body: &str| http_post(server.local_addr(), "/info", body).unwrap();
    let user_hex = format_hex_20(&[0x33; 20]);

    // Empty markets -> HTTP 500 state-not-loaded.
    let empty = send(&format!(
        r#"{{"type":"activeAssetData","user":"{user_hex}","coin":"BTC"}}"#
    ));
    assert_eq!(empty.status_code, 500);
    assert_eq!(
        empty.body,
        r#"{"error":"activeAssetData requires state that is not loaded"}"#
    );

    // Malformed payloads -> HTTP 422.
    for bad in [
        r#"{"type":"activeAssetData"}"#.to_owned(),
        format!(r#"{{"type":"activeAssetData","user":"{user_hex}"}}"#),
        r#"{"type":"activeAssetData","user":"0x1234","coin":"BTC"}"#.to_owned(),
        format!(r#"{{"type":"activeAssetData","user":"{user_hex}","coin":42}}"#),
    ] {
        assert_eq!(send(&bad).status_code, 422, "{bad}");
    }

    // Load markets including escaped coin name, 100/101-byte coin names, and edge-case invalid markets.
    let exact_100 = "D".repeat(100);
    let over_100 = "C".repeat(101);
    {
        let mut eng = engine.write().unwrap();
        let mut perps = eng.perps_mut();
        perps.markets.push(PerpMarket {
            name: "A\"B\\C".into(),
            sz_decimals: 2,
            margin_table: 5,
            oracle_px: 15_000,
            mark_px: 15_000,
        });
        perps.markets.push(PerpMarket {
            name: "ZERO_MARK".into(),
            sz_decimals: 2,
            margin_table: 5,
            oracle_px: 10_000,
            mark_px: 0,
        });
        perps.markets.push(PerpMarket {
            name: "BAD_DEC".into(),
            sz_decimals: 7,
            margin_table: 5,
            oracle_px: 10_000,
            mark_px: 10_000,
        });
        perps.markets.push(PerpMarket {
            name: "MISSING_TBL".into(),
            sz_decimals: 2,
            margin_table: 77,
            oracle_px: 10_000,
            mark_px: 10_000,
        });
        perps.markets.push(PerpMarket {
            name: exact_100.clone(),
            sz_decimals: 2,
            margin_table: 5,
            oracle_px: 10_000,
            mark_px: 10_000,
        });
        perps.markets.push(PerpMarket {
            name: over_100.clone(),
            sz_decimals: 2,
            margin_table: 5,
            oracle_px: 10_000,
            mark_px: 10_000,
        });
        // Give zero and sentinel addresses non-zero balances; #115 must mask both to zero!
        perps.balances.insert([0u8; 20], 100_000_000);
        perps.balances.insert(SENTINEL_USER, 100_000_000);
        perps.balances.insert([0x33; 20], 10_000_000);
    }

    let root = engine.read().unwrap().abci_state_root();

    // Escaped coin name round-trips properly for regular user.
    let escaped_req = serde_json::json!({
        "type": "activeAssetData",
        "user": user_hex,
        "coin": "A\"B\\C",
    })
    .to_string();
    let escaped_resp = send(&escaped_req);
    assert_eq!(escaped_resp.status_code, 200, "{}", escaped_resp.body);
    let expected = format!(
        r#"{{"user":"{user_hex}","coin":"A\"B\\C","leverage":{{"type":"cross","value":5}},"maxTradeSzs":["33.33","33.33"],"availableToTrade":["10.0","10.0"],"markPx":"1.5"}}"#
    );
    assert_eq!(escaped_resp.body, expected);

    // Zero address and #115 sentinel address echo their own address but mask all state to zero.
    for masked in [[0u8; 20], SENTINEL_USER] {
        let addr_hex = format_hex_20(&masked);
        let req = serde_json::json!({
            "type": "activeAssetData",
            "user": addr_hex,
            "coin": "A\"B\\C",
        })
        .to_string();
        let resp = send(&req);
        assert_eq!(resp.status_code, 200, "{}", resp.body);
        assert_eq!(
            resp.body,
            format!(
                r#"{{"user":"{addr_hex}","coin":"A\"B\\C","leverage":{{"type":"cross","value":5}},"maxTradeSzs":["0.0","0.0"],"availableToTrade":["0.0","0.0"],"markPx":"1.5"}}"#
            )
        );
    }

    // 100-byte coin name succeeds; 101-byte coin name fails closed (`#115` `0x2975edb`) even if listed.
    let exact_100_req = serde_json::json!({
        "type": "activeAssetData",
        "user": user_hex,
        "coin": exact_100,
    })
    .to_string();
    assert_eq!(send(&exact_100_req).status_code, 200);

    // Unknown coin, non-main DEX prefix, zero mark_px, sz_decimals > 6, missing custom table,
    // and >100-byte coin -> HTTP 500.
    for coin in ["UNKNOWN", "xyz:A\"B\\C", "ZERO_MARK", "BAD_DEC", "MISSING_TBL", over_100.as_str()] {
        let req = serde_json::json!({
            "type": "activeAssetData",
            "user": user_hex,
            "coin": coin,
        })
        .to_string();
        assert_eq!(send(&req).status_code, 500, "coin={coin}");
    }
    assert_eq!(engine.read().unwrap().abci_state_root(), root);
    server.stop();
}

#[test]
fn upgraded_info_api_serializers_reflect_live_engine_transitions() {
    let dir = Dir::new("upgraded-writers");
    let owner = Wallet::from_seed(0x41);
    let agent = Wallet::from_seed(0x42);

    let mut engine = dir.open();
    engine.credit_spot_user_balance(owner.address, 0, 0).unwrap();
    engine.begin_block_guard_mut().bucket_millis = 1_000;
    {
        let mut perps = engine.perps_mut();
        perps.markets.push(PerpMarket {
            name: "BTC".into(),
            sz_decimals: 5,
            margin_table: 40,
            oracle_px: 50_000,
            mark_px: 50_000,
        });
    }

    let engine = Arc::new(RwLock::new(engine));
    let server = start_server(Arc::clone(&engine));
    let send = |body: &str| http_post(server.local_addr(), "/info", body).unwrap();

    // `exchangeStatus` reflects live block timestamp advancing via #115 writer.
    let status0 = send(r#"{"type":"exchangeStatus"}"#);
    assert_eq!(status0.status_code, 200);
    assert_eq!(status0.body, r#"{"specialStatuses":null,"time":0}"#);

    // `meta`, `allPerpMetas`, `marginTable`, `perpDexs` reuse #115 `info-api` writers.
    let meta = send(r#"{"type":"meta"}"#);
    assert_eq!(meta.status_code, 200);
    assert_eq!(
        meta.body,
        r#"{"universe":[{"szDecimals":5,"name":"BTC","maxLeverage":40,"marginTableId":40}],"collateralToken":0}"#
    );
    let all_metas = send(r#"{"type":"allPerpMetas"}"#);
    assert_eq!(all_metas.status_code, 200);
    assert_eq!(all_metas.body, format!("[{}]", meta.body));

    let mt0 = send(r#"{"type":"marginTable","id":0}"#);
    assert_eq!(mt0.status_code, 200);
    assert_eq!(mt0.body, r#"{"description":"","marginTiers":[]}"#);
    let mt40 = send(r#"{"type":"marginTable","id":40}"#);
    assert_eq!(mt40.status_code, 200);
    assert_eq!(
        mt40.body,
        r#"{"description":"","marginTiers":[{"lowerBound":"0.0","maxLeverage":40}]}"#
    );

    let dexs = send(r#"{"type":"perpDexs"}"#);
    assert_eq!(dexs.status_code, 200);
    assert_eq!(dexs.body, "[null]");

    // Signed `approveAgent` with special characters in name -> updates `extraAgents`,
    // `userRole`, and `exchangeStatus` time simultaneously.
    let mut signature_chain_id_le = [0; 32];
    signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
    let ua = UserSignedAction {
        signature_chain_id_le,
        chain: ChainSelector::Testnet,
        action: UserAction::ApproveAgent {
            agent_address: agent.address,
            agent_name: Some("bot\"1"),
            nonce: NOW,
        },
    };
    let wire = ua.encode(ContainerMode::Map, DataMode::Binary).unwrap();
    let res = apply_block(&mut engine.write().unwrap(), NOW, &[owner.sign_user(&ua, &wire)]);
    assert_eq!(res, [ActionResult::Applied]);

    let status1 = send(r#"{"type":"exchangeStatus"}"#);
    assert_eq!(status1.status_code, 200);
    assert_eq!(status1.body, format!(r#"{{"specialStatuses":null,"time":{NOW}}}"#));

    let extra = send(&format!(
        r#"{{"type":"extraAgents","user":"{}"}}"#,
        format_hex_20(&owner.address)
    ));
    assert_eq!(extra.status_code, 200);
    assert_eq!(
        extra.body,
        format!(
            r#"[{{"name":"bot\"1","address":"{}","validUntil":{}}}]"#,
            format_hex_20(&agent.address),
            NOW + 90 * 86_400_000
        )
    );

    let role = send(&format!(
        r#"{{"type":"userRole","user":"{}"}}"#,
        format_hex_20(&agent.address)
    ));
    assert_eq!(role.status_code, 200);
    assert_eq!(
        role.body,
        format!(r#"{{"role":"agent","data":{{"user":"{}"}}}}"#, format_hex_20(&owner.address))
    );

    server.stop();
}

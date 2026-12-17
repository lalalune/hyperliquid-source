use std::fs;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use global_constants::ChainName;
use hl_node::engine::{NodeEngine, format_hex_20};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::node115_abstraction_kind_decoder::VARIANTS as ABSTRACTION_VARIANTS;
use hl_node::node115_finite_ratio_clamp::project_ratio;
use hl_node::node115_noop_preimage::{inner_digest, preimage};
use hl_node::node115_orderbook::tif_name_codec::Tif;
use hl_node::node115_orderbook::matching::{InsertOrderRequest, UnboundedRiskOracle};
use hl_node::node115_orderbook::trigger::{Tpsl, TriggerCondition, TriggerOrder};
use hl_node::node115_sstore_journaled::KECCAK_EMPTY;
use node115_assets::pdi::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hl-node-ob-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn orderbook_l2_all_mids_open_orders_trigger_persistence_and_spot_guards() {
    let data_dir = unique_temp_dir("orderbook-spot");
    let maker_bid = [0x11u8; 20];
    let maker_ask = [0x22u8; 20];

    // 1. Seed spot tokens, balances, resting limit orders, and trigger order; persist checkpoint
    {
        let mut eng = NodeEngine::open_or_restore(ChainName::Testnet, &data_dir).expect("open");
        let _usdc = eng.register_spot_token(SpotTokenSpec {
            name: "USDC".to_string(),
            sz_decimals: 6,
            wei_decimals: 8,
        });
        let hype = eng.register_spot_token(SpotTokenSpec {
            name: "HYPE".to_string(),
            sz_decimals: 2,
            wei_decimals: 8,
        });
        assert_eq!(hype, 1);

        // SpotClearinghouse balance guards (`0x3bf4fa0`, `0x3bf4950`, error 0x14)
        eng.credit_spot_user_balance(maker_bid, 1, 10_000).expect("credit");
        assert!(eng.spot_hold_fits_total(&maker_bid, 1, 10_000));
        assert!(!eng.spot_hold_fits_total(&maker_bid, 1, 10_001));
        assert_eq!(eng.spot_available_covering(&maker_bid, 1, 4_000), Ok(10_000));
        assert_eq!(eng.spot_available_covering(&maker_bid, 1, 10_001), Err(0x14));

        // Insert resting GTC bid (px=100, sz=50) and ask (px=104, sz=40) on asset 1 ("HYPE")
        let mut risk = UnboundedRiskOracle::default();
        let mut sink = NoopOverflowSink;
        eng.books_mut()
            .insert_order(
                1,
                InsertOrderRequest {
                    oid: 1001,
                    user: maker_bid,
                    side: Side::Bid,
                    limit_px: Px(100),
                    sz: Sz(50),
                    tif: Tif::Gtc,
                    reduce_only: false,
                    timestamp: 10,
                    cloid: None,
                },
                &mut risk,
                &mut sink,
            )
            .expect("insert bid");
        eng.books_mut()
            .insert_order(
                1,
                InsertOrderRequest {
                    oid: 1002,
                    user: maker_ask,
                    side: Side::Ask,
                    limit_px: Px(104),
                    sz: Sz(40),
                    tif: Tif::Gtc,
                    reduce_only: false,
                    timestamp: 11,
                    cloid: None,
                },
                &mut risk,
                &mut sink,
            )
            .expect("insert ask");
        assert_eq!(eng.book_bbo(1), (Some(Px(100)), Some(Px(104))));

        // Insert resting TriggerOrder for maker_bid
        eng.trigger_book_mut().insert(TriggerOrder {
            oid: 2001,
            user: maker_bid,
            side: Side::Ask,
            limit_px: Px(120),
            sz: Sz(25),
            reduce_only: true,
            is_position_tpsl: true,
            trigger: TriggerCondition {
                is_market: true,
                trigger_px: Px(115),
                tpsl: Tpsl::Tp,
            },
            timestamp: 12,
            cloid: None,
            peer_oid: None,
        });

        // Serve /info endpoints over real loopback TCP
        // The trigger order is part of the root.
        let root = eng.abci_state_root();
        assert_eq!(eng.compute_state_root().expect("root"), root);
        let resting = eng.trigger_orders_for_user(&maker_bid)[0].clone();
        eng.trigger_book_mut().cancel(&maker_bid, 2001).expect("cancel");
        assert_ne!(eng.abci_state_root(), root);
        eng.trigger_book_mut().insert(resting);
        assert_eq!(eng.abci_state_root(), root);

        let shared = Arc::new(RwLock::new(eng));
        let server = LocalHttpServer::start(
            Arc::clone(&shared),
            HttpServerConfig {
                bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
                serve_info: true,
                serve_evm_rpc: false,
            },
        )
        .expect("start server");
        let addr = server.local_addr();

        let (bids, asks) = shared.read().expect("read").book_l2_snapshot(1, None, None, 10);
        assert_eq!(bids.len(), 1);
        assert_eq!(bids[0].px, Px(100));
        assert_eq!(asks.len(), 1);
        assert_eq!(asks[0].px, Px(104));

        let wd2 = http_post(
            addr,
            "/info",
            &format!(r#"{{"type":"webData2","user":"{}"}}"#, format_hex_20(&maker_bid)),
        )
        .expect("webData2");
        assert_eq!(wd2.status_code, 200);
        assert!(wd2.body.contains(r#""HYPE":"102""#), "unexpected webData2 mids: {}", wd2.body);
        assert!(wd2.body.contains(r#""oid":1001"#), "unexpected webData2 orders: {}", wd2.body);

        let open = http_post(
            addr,
            "/info",
            &format!(r#"{{"type":"openOrders","user":"{}"}}"#, format_hex_20(&maker_bid)),
        )
        .expect("openOrders");
        assert_eq!(open.status_code, 200);
        assert!(open.body.contains(r#""oid":1001"#), "missing limit order: {}", open.body);
        assert!(!open.body.contains(r#""oid":2001"#), "trigger should only appear in frontendOpenOrders");

        let fe_open = http_post(
            addr,
            "/info",
            &format!(r#"{{"type":"frontendOpenOrders","user":"{}"}}"#, format_hex_20(&maker_bid)),
        )
        .expect("frontendOpenOrders");
        assert_eq!(fe_open.status_code, 200);
        assert!(fe_open.body.contains(r#""oid":1001"#));
        assert!(fe_open.body.contains(r#""oid":2001"#));
        assert!(fe_open.body.contains(r#""isTrigger":true"#));

        server.stop();
        shared.read().expect("read").persist_checkpoint().expect("persist");
    }

    // 2. Restart from disk and verify persisted TriggerOrder + spot balances survived cleanly
    {
        let eng = NodeEngine::open_or_restore(ChainName::Testnet, &data_dir).expect("restore");
        assert_eq!(eng.trigger_orders_for_user(&maker_bid).len(), 1);
        assert_eq!(eng.trigger_orders_for_user(&maker_bid)[0].oid, 2001);
        assert_eq!(eng.spot_available_covering(&maker_bid, 1, 5_000), Ok(10_000));
        let config = HttpServerConfig {
            bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            serve_info: true,
            serve_evm_rpc: false,
        };
        let server = LocalHttpServer::start(Arc::new(RwLock::new(eng)), config).expect("restart");
        let query = format!(r#"{{"type":"openOrders","user":"{}"}}"#, format_hex_20(&maker_bid));
        let open = http_post(server.local_addr(), "/info", &query).expect("openOrders");
        assert_eq!(open.status_code, 200);
        assert!(open.body.contains(r#""oid":1001"#), "order lost on restart: {}", open.body);
        server.stop();
    }

    // 3. Exercise newly wired MIT #115 crates (abstraction-kind, finite-ratio-clamp, noop-preimage, sstore-journaled)
    assert_eq!(ABSTRACTION_VARIANTS.len(), 7);
    let _proj = project_ratio(1.0f64.to_bits(), 2.0f64.to_bits());
    let pi = preimage(115, None, None);
    let dig = inner_digest(&pi);
    assert_ne!(dig, [0u8; 32]);
    assert_eq!(KECCAK_EMPTY[0], 0xc5);

    let _ = fs::remove_dir_all(&data_dir);
}

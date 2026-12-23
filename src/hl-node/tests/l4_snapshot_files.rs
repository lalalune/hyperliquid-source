//! `/info` `fileSnapshot` files against the bytes that the code of node #115
//! makes for the same orders. The vectors come from
//! `research/work-items/RE-012-i11361-l4-snapshot-replies/verify.py`.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use global_constants::ChainName;
use hl_node::engine::{NodeBlock, NodeEngine};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::perp_ledger::PerpMarket;
use node115_assets::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_orderbook::matching::InsertOrderRequest;
use node115_orderbook::tif_name_codec::Tif;
use serde_json::{Value, json};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-012-i11361-l4-snapshot-replies/vectors.json");

struct Node {
    dir: PathBuf,
    engine: Arc<RwLock<NodeEngine>>,
    server: LocalHttpServer,
    sent: usize,
}

fn serve(engine: &Arc<RwLock<NodeEngine>>) -> LocalHttpServer {
    let config = HttpServerConfig {
        bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        serve_info: true,
        serve_evm_rpc: false,
    };
    LocalHttpServer::start(Arc::clone(engine), config).unwrap()
}

impl Node {
    fn new(label: &str, vectors: &Value) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-l4f-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.join("db")).unwrap();
        for market in vectors["markets"].as_array().unwrap() {
            engine.perps_mut().markets.push(PerpMarket {
                name: market[0].as_str().unwrap().into(),
                sz_decimals: u8::try_from(market[1].as_u64().unwrap()).unwrap(),
                margin_table: 5,
                oracle_px: 10_000,
                mark_px: 10_000,
            });
        }
        for order in vectors["orders"].as_array().unwrap() {
            place(&mut engine, order);
        }
        assert_eq!(vectors["height"], 1);
        engine
            .apply_block(NodeBlock {
                height: 1,
                round: 1,
                proposer_id: 0,
                tx_payload: vec![],
                evm_kvs_writes: vec![],
            })
            .unwrap();
        let engine = Arc::new(RwLock::new(engine));
        let server = serve(&engine);
        Self { dir, engine, server, sent: 0 }
    }

    /// Send one request whose reply must be `null`.
    fn save(&mut self, request: Value, out: &str, height: bool) {
        // A request weighs 60 and a server admits 1,200 a minute.
        if self.sent == 20 {
            self.server = serve(&self.engine);
            self.sent = 0;
        }
        self.sent += 1;
        let body = json!({
            "type": "fileSnapshot",
            "request": request,
            "outPath": out,
            "includeHeightInOutput": height,
        });
        let reply = http_post(self.server.local_addr(), "/info", &body.to_string()).unwrap();
        assert_eq!((reply.status_code, reply.body.as_str()), (200, "null"), "{body}");
    }

    fn path(&self, name: &str) -> String {
        let path = self.dir.join(name).to_str().unwrap().to_owned();
        assert!(path.len() <= 100, "{path}");
        path
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn hex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

fn place(engine: &mut NodeEngine, order: &Value) {
    let word = |key: &str| order[key].as_u64().unwrap();
    let tif = match order["tif"].as_str().unwrap() {
        "Alo" => Tif::Alo,
        "Ioc" => Tif::Ioc,
        "Gtc" => Tif::Gtc,
        "FrontendMarket" => Tif::FrontendMarket,
        "LiquidationMarket" => Tif::LiquidationMarket,
        other => panic!("{other}"),
    };
    let request = InsertOrderRequest {
        oid: word("oid"),
        user: hex(order["user"].as_str().unwrap()),
        side: if order["side"] == "B" { Side::Bid } else { Side::Ask },
        limit_px: Px(word("px")),
        sz: Sz(word("orig")),
        tif,
        reduce_only: order["reduceOnly"].as_bool().unwrap(),
        timestamp: word("time"),
        cloid: order["cloid"].as_str().map(hex),
        builder: None,
    };
    let priority = order["priority"].as_u64().map(|rate| u32::try_from(rate).unwrap());
    engine
        .books_mut()
        .entry_or_default(u32::try_from(word("asset")).unwrap())
        .append_resting(&request, Sz(word("sz")), priority, &mut NoopOverflowSink)
        .unwrap();
}

#[test]
fn files_equal_the_bytes_of_node115() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let mut node = Node::new("eq", &vectors);
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 64);
    for (index, case) in cases.iter().enumerate() {
        let (extension, want) = match case["rmp"].as_str() {
            Some(text) => {
                let byte = |i| u8::from_str_radix(&text[i..i + 2], 16).unwrap();
                ("rmp", (0..text.len()).step_by(2).map(byte).collect())
            }
            None => ("json", case["json"].as_str().unwrap().as_bytes().to_vec()),
        };
        let mut request = json!({
            "type": "l4Snapshots",
            "includeUsers": case["users"],
            "includeTriggerOrders": case["triggers"],
            "includeL4Details": case["details"],
        });
        if !case["coin"].is_null() {
            request["coin"] = case["coin"].clone();
        }
        let out = node.path(&format!("{index}.{extension}"));
        node.save(request, &out, case["height"].as_bool().unwrap());
        let got = fs::read(&out).unwrap();
        assert_eq!(String::from_utf8_lossy(&got), String::from_utf8_lossy(&want), "case {index}");
        assert!(got == want, "case {index}");
    }
}

/// #115 drops these failures (`0x22b72aa`, `0x22b72e8`, `0x22b7219`) and answers `null`.
#[test]
fn a_dropped_failure_answers_null_and_leaves_no_file() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let mut node = Node::new("drop", &vectors);
    let request = |coin: &str| {
        json!({"type": "l4Snapshots", "coin": coin, "includeUsers": false, "includeTriggerOrders": false})
    };
    let long = "X".repeat(101);
    for coin in ["NOPE", "btc", "", "BTC ", "@1", "#1", "PURR/USDC", "zzz:BTC", &long[..100], &long] {
        for name in ["a.json", "a.rmp"] {
            let out = node.path(name);
            node.save(request(coin), &out, false);
            assert!(!fs::exists(&out).unwrap(), "{coin}");
        }
        node.save(request(coin), "/dev/null", false);
    }

    // Missing directories are made first.
    let deep = node.path("x/y/z.json");
    node.save(request("ETH"), &deep, false);
    assert!(fs::read_to_string(&deep).unwrap().contains("\"ETH\""));

    // A directory that cannot be made: its parent is a file.
    let blocked = node.path("x/y/z.json/b.json");
    node.save(request("ETH"), &blocked, false);
    assert!(fs::metadata(&deep).unwrap().is_file());

    // A later file replaces the earlier one.
    node.save(request("0G"), &deep, false);
    let text = fs::read_to_string(&deep).unwrap();
    assert!(text.contains("\"0G\"") && !text.contains("\"ETH\""));
}

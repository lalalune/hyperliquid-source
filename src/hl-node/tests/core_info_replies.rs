//! `/info` loopback HTTP replies for `maxMarketOrderNtls`, `spotMeta`,
//! `spotClearinghouseState`, `delegatorSummary`, `maxBuilderFee`, and `approvedBuilders`,
//! checked against live `#115` interpreted replies (including positive controls for
//! `maxBuilderFee` and `approvedBuilders`).
//! Evidence: `research/work-items/RE-012-i11361-core-info-replies`.

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use global_constants::ChainName;
use hl_node::engine::{NodeEngine, format_hex_20};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-012-i11361-core-info-replies/vectors.tsv");

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-core-info-{label}-{}", std::process::id()));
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

fn load_vectors() -> BTreeMap<(&'static str, &'static str), (u16, String)> {
    let mut expected = BTreeMap::new();
    for row in VECTORS.lines().skip(1) {
        let c: Vec<_> = row.split('\t').collect();
        expected.insert((c[0], c[1]), (c[2].parse::<u16>().unwrap(), c[3].to_owned()));
    }
    assert_eq!(expected.len(), 9);
    expected
}

fn with_server(
    label: &str,
    setup: impl FnOnce(&mut NodeEngine),
    check: impl FnOnce(&dyn Fn(&str) -> (u16, String)),
) {
    let dir = Dir::new(label);
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
    setup(&mut engine);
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
fn baseline_replies_match_interpreted_node_115_vectors() {
    let expected = load_vectors();
    let user = format_hex_20(&[0x07; 20]);
    let builder = format_hex_20(&[0xfe; 20]);

    with_server("baseline", |_| {}, |ask| {
        assert_eq!(
            ask(r#"{"type":"maxMarketOrderNtls"}"#),
            expected[&("maxMarketOrderNtls", "constant_tiers")]
        );
        assert_eq!(
            ask(r#"{"type":"spotMeta"}"#),
            expected[&("spotMeta", "empty_no_debug")]
        );
        assert_eq!(
            ask(r#"{"type":"spotMeta","includeDebugDetails":true}"#),
            expected[&("spotMeta", "empty_with_debug")]
        );
        assert_eq!(
            ask(&format!(r#"{{"type":"spotClearinghouseState","user":"{user}"}}"#)),
            expected[&("spotClearinghouseState", "empty_user")]
        );
        assert_eq!(
            ask(&format!(r#"{{"type":"delegatorSummary","user":"{user}"}}"#)),
            expected[&("delegatorSummary", "no_native_token")]
        );
        assert_eq!(
            ask(&format!(
                r#"{{"type":"maxBuilderFee","user":"{user}","builder":"{builder}"}}"#
            )),
            expected[&("maxBuilderFee", "absent_user")]
        );
        assert_eq!(
            ask(&format!(r#"{{"type":"approvedBuilders","user":"{user}"}}"#)),
            expected[&("approvedBuilders", "absent_user")]
        );
    });
}

#[test]
fn builder_approval_positive_controls_match_node_115_vectors() {
    let expected = load_vectors();
    let user_bytes = [0x07u8; 20];
    let builder_a = [0x0au8; 20];
    let builder_b = [0xfeu8; 20];
    let user = format_hex_20(&user_bytes);
    let builder_b_hex = format_hex_20(&builder_b);
    let other_user = format_hex_20(&[0x99u8; 20]);

    with_server(
        "builders",
        |engine| {
            // Insert out of sorted order to confirm canonical ascending address order.
            engine.approve_builder_fee(user_bytes, builder_b, 12);
            engine.approve_builder_fee(user_bytes, builder_a, 34);
        },
        |ask| {
            assert_eq!(
                ask(&format!(
                    r#"{{"type":"maxBuilderFee","user":"{user}","builder":"{builder_b_hex}"}}"#
                )),
                expected[&("maxBuilderFee", "positive_control_12")]
            );
            assert_eq!(
                ask(&format!(r#"{{"type":"approvedBuilders","user":"{user}"}}"#)),
                expected[&("approvedBuilders", "positive_control_two")]
            );
            assert_eq!(
                ask(&format!(r#"{{"type":"approvedBuilders","user":"{other_user}"}}"#)),
                expected[&("approvedBuilders", "absent_user")]
            );
        },
    );
}

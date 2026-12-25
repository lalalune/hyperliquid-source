//! Files over loopback HTTP and of the command against the bytes that the code of
//! node #115 makes for the same state.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use action_dispatch::{referral_code::Referrer, set_referrer};
use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use global_constants::ChainName;
use l1_shared::daycount_date::node115_date_from_ce_days;
use node115_fees::credit::FeeCell;
use serde_json::{Value, json};

use super::joined;
use crate::engine::{NodeBlock, NodeEngine};
use crate::http_server::{HttpServerConfig, LocalHttpServer, http_post};

const VECTORS: &str =
    include_str!("../../../../../research/work-items/RE-012-i11361-referrer-states-file/vectors.json");

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-refs-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn address(text: &str) -> [u8; 20] {
    assert_eq!(text.len(), 40);
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

fn word(value: &Value) -> u32 {
    u32::try_from(value.as_u64().unwrap()).unwrap()
}

/// The modelled state of `verify.py`, stored in the ledgers of a node at height 1.
fn node(dir: &Path, vectors: &Value, state: &str) -> NodeEngine {
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, dir).unwrap();
    let state = &vectors["states"][state];
    let ledgers = &mut engine.ledgers;
    for (index, decimals) in vectors["decimals"].as_array().unwrap().iter().enumerate() {
        ledgers.spot.tokens.push(SpotTokenSpec {
            name: format!("T{index}"),
            sz_decimals: 0,
            wei_decimals: u8::try_from(decimals.as_u64().unwrap()).unwrap(),
        });
    }
    for (owner, code) in state["codes"].as_object().unwrap() {
        let mut history = std::collections::BTreeMap::new();
        for link in state["links"].get(owner).and_then(Value::as_array).into_iter().flatten() {
            let days = i32::try_from(link[1].as_i64().unwrap()).unwrap();
            let date = node115_date_from_ce_days(days);
            history.insert(address(link[0].as_str().unwrap()), [date, word(&link[2]), word(&link[3])]);
        }
        let record = Referrer {
            code: code.as_str().unwrap().into(),
            history,
            remaining: 3,
            bucket: 4,
            configured_quota: 5,
        };
        ledgers.referrals.referrers.insert(address(owner), record);
    }
    for user in state["fee_users"].as_array().unwrap() {
        let user = address(user.as_str().unwrap());
        ledgers.referral_links.users.insert(user, set_referrer::User::default());
    }
    for (user, cells) in state["cells"].as_object().unwrap() {
        let user = address(user);
        for (token, cell) in cells.as_object().unwrap() {
            let (token, amount) = (token.parse().unwrap(), |key: &str| cell[key].as_u64().unwrap());
            ledgers.referrals.volume_rows.entry(user).or_default().insert(token, amount("volume"));
            let cell = FeeCell {
                extra_credit: 0,
                credit: amount("credit"),
                primary_paid: amount("paid"),
                net_fee: amount("net"),
                protocol_fee: amount("protocol"),
            };
            if cell != FeeCell::default() {
                ledgers.referral_links.fees.insert((user, token), cell);
            }
        }
    }
    assert_eq!(vectors["height"], 1);
    let block = NodeBlock { height: 1, round: 1, proposer_id: 0, tx_payload: vec![], evm_kvs_writes: vec![] };
    engine.apply_block(block).unwrap();
    engine
}

fn serve(engine: NodeEngine) -> LocalHttpServer {
    let config = HttpServerConfig {
        bind_addr: std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
        serve_info: true,
        serve_evm_rpc: false,
    };
    LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap()
}

fn ask(server: &LocalHttpServer, out: &str, height: bool) -> (u16, String) {
    let body = json!({
        "type": "fileSnapshot",
        "request": {"type": "referrerStates"},
        "outPath": out,
        "includeHeightInOutput": height,
    });
    let reply = http_post(server.local_addr(), "/info", &body.to_string()).unwrap();
    (reply.status_code, reply.body)
}

fn null() -> (u16, String) {
    (200, "null".into())
}

#[test]
fn files_equal_the_bytes_of_node115() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 16);
    for state in ["small", "many", "wide", "empty"] {
        let dir = Dir::new(state);
        node(&dir.0.join("db"), &vectors, state).persist_checkpoint().unwrap();
        // The checkpoint keeps every input of the file.
        let restored = NodeEngine::inspect(ChainName::Testnet, &dir.0.join("db")).unwrap();
        let engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0.join("db")).unwrap();
        let server = serve(engine);
        let mut compared = 0;
        for case in cases.iter().filter(|case| case["state"] == state) {
            let height = case["height"].as_bool().unwrap();
            let (extension, want) = match case["rmp"].as_str() {
                Some(text) => {
                    let byte = |i| u8::from_str_radix(&text[i..i + 2], 16).unwrap();
                    ("rmp", (0..text.len()).step_by(2).map(byte).collect())
                }
                None => ("json", case["json"].as_str().unwrap().as_bytes().to_vec()),
            };
            let check = |out: &str| {
                let got = std::fs::read(out).unwrap();
                assert_eq!(String::from_utf8_lossy(&got), String::from_utf8_lossy(&want), "{state} {out}");
                assert!(got == want, "{state} {out}");
            };
            let out = dir.0.join(format!("{height}.{extension}"));
            assert_eq!(ask(&server, out.to_str().unwrap(), height), null());
            check(out.to_str().unwrap());
            if !height {
                let out = dir.0.join(format!("command/{state}.{extension}"));
                restored.save_referrer_states(out.to_str().unwrap()).unwrap();
                check(out.to_str().unwrap());
            }
            compared += 1;
        }
        assert_eq!(compared, 4);
    }
}

#[test]
fn a_failed_write_answers_null_and_a_missing_token_is_refused() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let dir = Dir::new("fail");
    let mut engine = node(&dir.0.join("db"), &vectors, "small");
    let blocked = dir.0.join("file");
    std::fs::write(&blocked, "x").unwrap();
    let blocked = blocked.join("a.json");
    assert!(engine.save_referrer_states(blocked.to_str().unwrap()).is_err());
    let server = serve(engine);
    assert_eq!(ask(&server, blocked.to_str().unwrap(), false), null());
    assert_eq!(ask(&server, "/dev/null", false), null());
    assert_eq!(ask(&server, &"x".repeat(101), false).0, 500);
    drop(server);

    let dir = Dir::new("token");
    engine = node(&dir.0.join("db"), &vectors, "small");
    engine.ledgers.spot.tokens.truncate(3);
    let out = dir.0.join("a.json");
    let server = serve(engine);
    assert_eq!(ask(&server, out.to_str().unwrap(), false).0, 500);
    assert!(!out.exists());
}

#[test]
fn the_date_word_gives_its_day_from_the_first_to_the_last_year() {
    let start = node115_date_from_ce_days(719_163);
    assert_eq!(joined([start, 0, 0]), 0);
    assert_eq!(joined([start, 0, 999_999]), 0);
    assert_eq!(joined([start, 86_399, 999_999_999]), 86_399_999);
    for days in (1..95_745_399).step_by(10_007) {
        let want = (i64::from(days) - 719_163) * 86_400_000;
        assert_eq!(joined([node115_date_from_ce_days(days), 0, 0]), want.max(0) as u64, "{days}");
    }
    assert_eq!(joined([node115_date_from_ce_days(-400_000), 0, 0]), 0);
}

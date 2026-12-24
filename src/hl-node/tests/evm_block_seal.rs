//! Hash, header and replies of EVM blocks that this node executed, against the bytes that
//! the code of node #115 makes for the same transactions and receipts
//! (`research/work-items/RE-012-i11361-block-seal`).

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use evm::{
    AccessListItem, EvmAccountRecord, ExecutorConfig, HyperEvmSpecId, L1Effect, Transaction, TxEnvelope,
    TxKind, U256, keccak256,
};
use global_constants::ChainName;
use hl_node::engine::NodeEngine;
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use serde_json::Value;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-012-i11361-block-seal/vectors.json");

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn bytes(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn array<const N: usize>(value: &Value) -> [u8; N] {
    bytes(value).try_into().unwrap()
}

fn transaction(tx: &Value) -> Transaction {
    let small = |key: &str| tx[key].as_u64().unwrap();
    let kind = tx["kind"].as_str().unwrap();
    let price = |key| U256::from_u64(small(if kind == "eip1559" { key } else { "gas_price" }));
    let list = tx.get("access_list").and_then(Value::as_array).into_iter().flatten();
    Transaction {
        caller: array(&tx["from"]),
        kind: if tx["to"].is_null() { TxKind::Create } else { TxKind::Call(array(&tx["to"])) },
        nonce: small("nonce"),
        value: U256::from_u64(small("value")),
        data: bytes(&tx["input"]),
        gas_limit: small("gas_limit"),
        max_fee_per_gas: price("max_fee"),
        max_priority_fee_per_gas: price("priority_fee"),
        access_list: list
            .map(|item| AccessListItem {
                address: array(&item["address"]),
                slots: item["storage_keys"].as_array().unwrap().iter().map(array).collect(),
            })
            .collect(),
        hash: [0; 32],
        envelope: Some(TxEnvelope {
            tx_type: ["legacy", "eip2930", "eip1559"].iter().position(|name| *name == kind).unwrap() as u8,
            chain_id: tx.get("chain_id").map(|id| id.as_u64().unwrap()),
            y_parity: small("parity") == 1,
            r: U256::from_be_bytes(array(&tx["r"])),
            s: U256::from_be_bytes(array(&tx["s"])),
        }),
    }
}

/// Executes the transactions of a block and checks that the receipts are those of the vectors.
fn build(engine: &mut NodeEngine, block: &Value, chain_id: u64) {
    let rows = block["rows"].as_array().unwrap();
    let txs: Vec<_> = rows.iter().map(|row| transaction(&row["tx"])).collect();
    let (time, fee) = (block["timestamp"].as_u64().unwrap(), block["base_fee"].as_u64().unwrap());
    let config = ExecutorConfig { chain_id, ..ExecutorConfig::default() };
    let mut effects: Vec<L1Effect> = Vec::new();
    let spec = HyperEvmSpecId::Prague;
    let output = if block["big"] == true {
        engine.build_big_evm_block_and_apply_l1_effects(
            time, fee, spec, config, &txs, None, &|_, _| false, &mut effects,
        )
    } else {
        engine.build_small_evm_block_and_apply_l1_effects(
            time, fee, spec, config, &txs, None, &|_, _| false, &mut effects,
        )
    };
    output.unwrap();
    let number = block["number"].as_u64().unwrap();
    let stored = engine.evm_block_at(number).unwrap();
    let got: Vec<_> = stored.receipts.iter().map(|r| (u64::from(r.status), r.gas_used, r.logs.len())).collect();
    let want: Vec<_> = rows
        .iter()
        .map(|row| {
            let word = |key: &str| row[key].as_u64().unwrap();
            (word("status"), word("gas"), row["logs"].as_array().unwrap().len())
        })
        .collect();
    assert_eq!(got, want, "block {number}");
}

fn serve(engine: NodeEngine) -> LocalHttpServer {
    let config = HttpServerConfig {
        bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        serve_info: false,
        serve_evm_rpc: true,
    };
    LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap()
}

/// The text of the result, not parsed, so that the order of the keys counts.
fn ask(server: &LocalHttpServer, method: &str, params: &str) -> String {
    let request = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    let reply = http_post(server.local_addr(), "/evm", &request).unwrap();
    assert_eq!(reply.status_code, 200);
    let (_, result) = reply.body.split_once(r#""result":"#).unwrap_or_else(|| panic!("{}", reply.body));
    result.trim_end().strip_suffix('}').unwrap().to_string()
}

fn check(server: &LocalHttpServer, blocks: &[Value]) {
    for block in blocks {
        let (hashes, full) = (block["hashes"].as_str().unwrap(), block["full"].as_str().unwrap());
        let hash = block["hash"].as_str().unwrap();
        for (selector, method) in [
            (format!("0x{:x}", block["number"].as_u64().unwrap()), "Number"),
            (format!("0x{hash}"), "Hash"),
        ] {
            let method = format!("eth_getBlockBy{method}");
            assert_eq!(ask(server, &method, &format!(r#"["{selector}",false]"#)), hashes);
            assert_eq!(ask(server, &method, &format!(r#"["{selector}",true]"#)), full);
        }
        let number = format!("0x{:x}", block["number"].as_u64().unwrap());
        let view: Value = serde_json::from_str(hashes).unwrap();
        for (index, tx) in view["transactions"].as_array().unwrap().iter().enumerate().step_by(3) {
            let one = ask(server, "eth_getTransactionByHash", &format!("[{tx}]"));
            assert!(full.contains(&one) && one.contains(&tx.to_string()));
            for (selector, by) in [(&number, "Number"), (&format!("0x{hash}"), "Hash")] {
                let method = format!("eth_getTransactionByBlock{by}AndIndex");
                assert_eq!(ask(server, &method, &format!(r#"["{selector}","0x{index:x}"]"#)), one);
            }
        }
    }
}

#[test]
fn executed_blocks_have_the_hash_and_the_replies_of_node115() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let blocks = vectors["blocks"].as_array().unwrap();
    assert_eq!(blocks.iter().map(|b| b["rows"].as_array().unwrap().len()).collect::<Vec<_>>(), [0, 5, 130, 16]);
    let dir = Dir(std::env::temp_dir().join(format!("hl-evm-seal-{}", std::process::id())));
    let _ = fs::remove_dir_all(&dir.0);
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
    engine.evm_state_mut().set_account(
        [0xa1; 20],
        EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
    );
    // LOG2 of 64 zero bytes with the topics of the vectors, then LOG0 of nothing.
    let topics = &blocks[1]["rows"][2]["logs"][0]["topics"];
    let mut emitter = vec![0x7f];
    emitter.extend(bytes(&topics[1]));
    emitter.push(0x7f);
    emitter.extend(bytes(&topics[0]));
    emitter.extend([0x60, 64, 0x60, 0, 0xa2, 0x60, 0, 0x60, 0, 0xa0, 0]);
    for (address, code) in [([0xe1; 20], emitter), ([0xf0; 20], vec![0x60, 0, 0x60, 0, 0xfd])] {
        engine.evm_state_mut().set_contract(address, keccak256(&code), code);
    }
    for block in blocks {
        build(&mut engine, block, vectors["chain_id"].as_u64().unwrap());
    }
    engine.persist_checkpoint().unwrap();
    let server = serve(engine);
    check(&server, blocks);
    server.stop();
    // The checkpoint keeps everything that the replies show.
    let server = serve(NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap());
    check(&server, blocks);
    server.stop();
}

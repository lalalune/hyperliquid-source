//! Hash, header and replies of EVM blocks that this node executed, against the bytes that
//! the code of node #115 makes for the same transactions and receipts
//! (`research/work-items/RE-012-i11361-block-seal`). Then the receipts, logs, fee history and
//! system transactions of these blocks (`RE-012-i11361-block-reads`).

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use evm::{
    AccessListItem, EvmAccountRecord, ExecutorConfig, HyperEvmSpecId, L1Effect, Transaction, TxEnvelope,
    TxKind, U256, keccak256,
};
use evm_rpc::system_tx::{
    SpotTokenRegistry, SystemTxWire, TransactionWire, TxLegacyWire, resolve_system_tx_sender,
    system_tx_rlp_signed_zero,
};
use global_constants::ChainName;
use hl_node::engine::NodeEngine;
use hl_node::evm_blocks::{StoredEvmTx, TxSigning};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use serde_json::{Value, json};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-012-i11361-block-seal/vectors.json");
const READS: &str =
    include_str!("../../../research/work-items/RE-012-i11361-block-reads/vectors.json");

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

/// The text behind the id, not parsed, so that the order of the keys counts.
fn post(server: &LocalHttpServer, method: &str, params: &str) -> String {
    let request = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    let reply = http_post(server.local_addr(), "/evm", &request).unwrap();
    assert_eq!(reply.status_code, 200);
    let (_, member) = reply.body.split_once(r#""id":1,"#).unwrap_or_else(|| panic!("{}", reply.body));
    member.trim_end().strip_suffix('}').unwrap().to_string()
}

fn ask(server: &LocalHttpServer, method: &str, params: &str) -> String {
    let member = post(server, method, params);
    member.strip_prefix(r#""result":"#).unwrap_or_else(|| panic!("{member}")).to_string()
}

/// A system transaction as the caller of the node records it, with the sender that #115 finds.
fn system_transaction(row: &Value, registry: &SpotTokenRegistry) -> StoredEvmTx {
    let small = |key: &str| row[key].as_u64().unwrap();
    let wire = SystemTxWire {
        tx: TransactionWire::Legacy(TxLegacyWire {
            chain_id: Some(small("chain_id")),
            nonce: small("nonce"),
            gas_price: small("gas_price").into(),
            gas_limit: small("gas_limit"),
            to: Some(array(&row["to"])),
            value: U256::from_u64(small("value")),
            input: bytes(&row["input"]),
        }),
        from: row.get("from").map(array),
    };
    StoredEvmTx {
        hash: keccak256(&system_tx_rlp_signed_zero(&wire.tx)),
        from: resolve_system_tx_sender(&wire, registry),
        to: wire.tx.to(),
        value: small("value").into(),
        gas: small("gas_limit"),
        gas_price: small("gas_price").into(),
        nonce: small("nonce"),
        input: bytes(&row["input"]),
        dynamic_fee: None,
        tx_type: 0,
        signing: TxSigning { chain_id: Some(small("chain_id")), ..TxSigning::default() },
    }
}

/// Equal texts; if not, where they part.
fn same(got: &str, want: &str, what: &str) {
    if got != want {
        let at = got.bytes().zip(want.bytes()).take_while(|(a, b)| a == b).count().saturating_sub(60);
        let part = |text: &str| text.chars().skip(at).take(200).collect::<String>();
        panic!("{what}: got ..{}, #115 gives ..{}", part(got), part(want));
    }
}

/// Receipts, logs, fee history and system transactions, whole replies as text.
fn check_reads(server: &LocalHttpServer, blocks: &[Value], reads: &Value) {
    for (block, seen) in blocks.iter().zip(reads["blocks"].as_array().unwrap()) {
        let receipts: Vec<_> = seen["receipts"].as_array().unwrap().iter().map(|r| r.as_str().unwrap()).collect();
        let whole = format!("[{}]", receipts.join(","));
        let (number, hash) = (block["number"].as_u64().unwrap(), block["hash"].as_str().unwrap());
        assert_eq!(seen["number"], number);
        for selector in [format!("0x{number:x}"), format!("0x{hash}")] {
            same(&ask(server, "eth_getBlockReceipts", &format!(r#"["{selector}"]"#)), &whole, "receipts of a block");
        }
        let view: Value = serde_json::from_str(block["hashes"].as_str().unwrap()).unwrap();
        for (tx, receipt) in view["transactions"].as_array().unwrap().iter().zip(receipts) {
            same(&ask(server, "eth_getTransactionReceipt", &format!("[{tx}]")), receipt, "a receipt");
        }
    }
    let hex = |value: &Value| json!(format!("0x{}", value.as_str().unwrap()));
    let list = |value: &Value| Value::from(value.as_array().unwrap().iter().map(hex).collect::<Vec<_>>());
    for case in reads["logs"].as_array().unwrap() {
        let block = |key: &str| json!(format!("0x{:x}", case[key].as_u64().unwrap()));
        let mut filter = json!({"fromBlock": block("first"), "toBlock": block("last")});
        if let Some(addresses) = case.get("addresses") {
            filter["address"] = list(addresses);
        }
        if let Some(topics) = case.get("topics") {
            let any = |set: &Value| if set.as_array().unwrap().is_empty() { Value::Null } else { list(set) };
            filter["topics"] = Value::from(topics.as_array().unwrap().iter().map(any).collect::<Vec<_>>());
        }
        let name = case["name"].as_str().unwrap();
        same(&post(server, "eth_getLogs", &json!([filter]).to_string()), &outcome(case), name);
        // The same block by its hash.
        if case["first"] == case["last"] {
            let first = case["first"].as_u64().unwrap() as usize;
            let params = json!([{"blockHash": hex(&blocks[first - 1]["hash"])}]).to_string();
            same(&post(server, "eth_getLogs", &params), &outcome(case), &params);
        }
    }
    for case in reads["histories"].as_array().unwrap() {
        let params = format!(
            r#"["0x{:x}","0x{:x}",{}]"#,
            case["count"].as_u64().unwrap(),
            case["newest"].as_u64().unwrap(),
            case["percentiles"],
        );
        same(&post(server, "eth_feeHistory", &params), &outcome(case), &params);
    }
    let system = &reads["system"];
    let hash = blocks[1]["hash"].as_str().unwrap();
    for (by, selector) in [("Number", "0x2".to_string()), ("Hash", format!("0x{hash}"))] {
        let method = format!("eth_getSystemTxsByBlock{by}");
        same(&ask(server, &method, &format!(r#"["{selector}"]"#)), system["result"].as_str().unwrap(), &method);
    }
}

/// The member that a vector asks for: a result, or an error.
fn outcome(case: &Value) -> String {
    match case.get("error") {
        Some(error) => format!(r#""error":{error}"#),
        None => format!(r#""result":{}"#, case["result"].as_str().unwrap()),
    }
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

// Open the native database after the engine has released its handles.
// The expectations below come from the #115 seal and receipt fixtures.
fn check_archive(home: &std::path::Path, blocks: &[Value], system: &Value) {
    use node115_archive_block::{
        EvmBlockWire,
        index::{ArchiveIndex, EvmTxLookup},
        transaction::TransactionWire as ArchiveTx,
        wire::TxTypeWire,
    };
    let hub = node115_rocksdb_checkpoint::OwnedHome::<false>::new(home.to_str().unwrap().to_owned())
        .into_hub(Some(0));
    let archive = ArchiveIndex::new(&hub).unwrap();
    let reader = archive.block_reader();
    let system_rows = system["rows"].as_array().unwrap();
    let replies: Vec<Value> = serde_json::from_str(system["result"].as_str().unwrap()).unwrap();
    assert_eq!(system_rows.len(), replies.len());
    for block in blocks {
        let height = block["number"].as_u64().unwrap();
        let hash: [u8; 32] = array(&block["hash"]);
        assert_eq!(archive.block_number(&hash), Some(height));
        let row = reader.block(height).unwrap();
        let EvmBlockWire::Reth115(checked) = row.block;
        assert_eq!(checked.hash().0, hash);
        let txs = &checked.body().transactions;
        let rows = block["rows"].as_array().unwrap();
        let hashes: Value = serde_json::from_str(block["hashes"].as_str().unwrap()).unwrap();
        assert_eq!(txs.len(), rows.len());
        assert_eq!(row.receipts.len(), rows.len());
        assert!(row.read_precompile_calls.0.is_empty());
        assert_eq!(row.highest_precompile_address, None);
        if height == system["number"].as_u64().unwrap() {
            // The engine retains the sender after registry resolution. The
            // read fixture covers two inferred senders and an explicit one.
            assert_eq!(row.system_txs.len(), system_rows.len());
            for ((stored, input), reply) in row.system_txs.iter().zip(system_rows).zip(&replies) {
                assert_eq!(format!("{:#x}", stored.from.unwrap()), reply["from"]);
                assert!(stored.receipt.is_none());
                let ArchiveTx::Legacy(tx) = &stored.tx else {
                    panic!("expected a legacy system transaction")
                };
                assert_eq!(input["kind"], "legacy");
                assert_eq!(tx.chain_id, input["chain_id"].as_u64());
                assert_eq!(tx.nonce, input["nonce"].as_u64().unwrap());
                assert_eq!(tx.gas_price, u128::from(input["gas_price"].as_u64().unwrap()));
                assert_eq!(tx.gas_limit, input["gas_limit"].as_u64().unwrap());
                assert_eq!(tx.to.to().unwrap().as_slice(), bytes(&input["to"]));
                assert_eq!(tx.value, alloy_primitives::U256::from(input["value"].as_u64().unwrap()));
                assert_eq!(tx.input.as_ref(), bytes(&input["input"]));
                // Only the ordinary signed transactions produce Et keys.
                let digest: [u8; 32] = array(&Value::from(
                    reply["hash"].as_str().unwrap().strip_prefix("0x").unwrap(),
                ));
                assert_eq!(archive.transaction(&digest), None);
            }
        } else {
            assert!(row.system_txs.is_empty());
        }
        let mut gas = 0;
        for (i, expected) in rows.iter().enumerate() {
            let digest = txs[i].tx_hash();
            assert_eq!(hashes["transactions"][i], format!("{digest:#x}"));
            assert_eq!(
                archive.transaction(&digest.0),
                Some(EvmTxLookup { block_number: height, index: i as u64 })
            );
            let receipt = &row.receipts[i];
            let kind = match expected["tx"]["kind"].as_str().unwrap() {
                "legacy" => TxTypeWire::Legacy,
                "eip2930" => TxTypeWire::Eip2930,
                "eip1559" => TxTypeWire::Eip1559,
                other => panic!("unrecognized seal fixture {other}"),
            };
            assert_eq!(receipt.tx_type, kind);
            gas += expected["gas"].as_u64().unwrap();
            assert_eq!(receipt.cumulative_gas_used, gas);
            assert_eq!(receipt.success, expected["status"] == 1);
            let logs = expected["logs"].as_array().unwrap();
            assert_eq!(receipt.logs.len(), logs.len());
            for (log, raw) in receipt.logs.iter().zip(logs) {
                assert_eq!(log.address.as_slice(), bytes(&raw["address"]));
                assert_eq!(log.data.data.as_ref(), bytes(&raw["data"]));
                let topics = raw["topics"].as_array().unwrap();
                assert_eq!(log.data.topics().len(), topics.len());
                for (topic, word) in log.data.topics().iter().zip(topics) {
                    assert_eq!(topic.as_slice(), bytes(word));
                }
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
    let reads: Value = serde_json::from_str(READS).unwrap();
    let mut registry = SpotTokenRegistry::default();
    for (contract, token) in reads["system"]["registry"].as_object().unwrap() {
        let token = token.as_u64().unwrap() as usize;
        registry.token_evm_contracts.resize(token + 1, None);
        registry.token_evm_contracts[token] = Some(array(&Value::from(contract.as_str())));
    }
    let system = reads["system"]["rows"].as_array().unwrap();
    let system = system.iter().map(|row| system_transaction(row, &registry)).collect();
    engine.record_evm_system_transactions(reads["system"]["number"].as_u64().unwrap(), system).unwrap();
    engine.persist_checkpoint().unwrap();
    let server = serve(engine);
    check(&server, blocks);
    check_reads(&server, blocks, &reads);
    server.stop();
    check_archive(&dir.0, blocks, &reads["system"]);
    // The checkpoint keeps everything that the replies show.
    let server = serve(NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap());
    check(&server, blocks);
    check_reads(&server, blocks, &reads);
    server.stop();
    check_archive(&dir.0, blocks, &reads["system"]);
}

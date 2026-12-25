//! Parameters of `eth_call`, `eth_estimateGas`, `eth_feeHistory`, `eth_getLogs` and
//! `eth_sendRawTransaction`, against node #115 in `RE-012-i11361-evm-simulation-params`: what the
//! method receives, or the whole reply that refuses it.

use std::collections::BTreeSet;

use evm_rpc::{LogBounds, NumberSelector};
use serde_json::{Map, Value, json};

use super::call_params::{self, TransactionRequest};
use super::state_params::{Block, Quantity};
use super::*;

const VECTORS: &str =
    include_str!("../../../../research/work-items/RE-012-i11361-evm-simulation-params/vectors.json");

fn hex(bytes: impl AsRef<[u8]>) -> Value {
    format!("0x{}", bytes.as_ref().iter().map(|byte| format!("{byte:02x}")).collect::<String>()).into()
}

fn quantity<const N: usize>(value: &Quantity<N>) -> Value {
    let digits: String = value.0.to_be_bytes().iter().map(|byte| format!("{byte:02x}")).collect();
    let digits = digits.trim_start_matches('0');
    format!("0x{}", if digits.is_empty() { "0" } else { digits }).into()
}

fn number(selector: NumberSelector) -> Value {
    match selector.number {
        Some(number) => format!("number {number}"),
        None => ["latest", "finalized", "safe", "earliest", "pending"][selector.raw_mode as usize].into(),
    }
    .into()
}

fn request(request: &TransactionRequest) -> Value {
    let mut out = Map::new();
    let mut add = |name: &str, value: Option<Value>| {
        if let Some(value) = value {
            out.insert(name.into(), value);
        }
    };
    add("from", request.from.map(|from| hex(from.0)));
    add("to", request.to.map(|to| hex(to.0)));
    add("gasPrice", request.gas_price.as_ref().map(quantity));
    add("maxFeePerGas", request.max_fee_per_gas.as_ref().map(quantity));
    add("maxPriorityFeePerGas", request.max_priority_fee_per_gas.as_ref().map(quantity));
    add("maxFeePerBlobGas", request.max_fee_per_blob_gas.as_ref().map(quantity));
    add("gas", request.gas.as_ref().map(quantity));
    add("nonce", request.nonce.as_ref().map(quantity));
    add("chainId", request.chain_id.as_ref().map(quantity));
    add("value", request.value.as_ref().map(quantity));
    add("type", request.kind.as_ref().map(quantity));
    add("input", request.input.input.as_ref().map(|data| hex(&data.0)));
    add("data", request.input.data.as_ref().map(|data| hex(&data.0)));
    let hashes = request.blob_versioned_hashes.as_ref();
    add("blobVersionedHashes", hashes.map(|hashes| hashes.iter().map(|hash| hex(hash.0)).collect()));
    add("accessList", request.access_list.as_ref().map(|items| {
        let row = |item: &call_params::AccessListItem| -> Value {
            std::iter::once(hex(item.address.0)).chain(item.storage_keys.iter().map(|key| hex(key.0))).collect()
        };
        items.iter().map(row).collect()
    }));
    add("authorizationList", request.authorization_list.as_ref().map(|items| {
        let row = |item: &call_params::Authorization| {
            json!({
                "chainId": quantity(&item.chain_id), "nonce": quantity(&item.nonce), "address": hex(item.address.0),
                "r": quantity(&item.r), "s": quantity(&item.s), "yParity": quantity(&item.y_parity),
            })
        };
        items.iter().map(row).collect()
    }));
    out.into()
}

/// What the method reads, in the words of the packet.
fn received(method: &str, params: Option<&[u8]>) -> Result<Value, RpcError> {
    Ok(match method {
        "eth_call" | "eth_estimateGas" => {
            let read = if method == "eth_call" { call_params::call } else { call_params::estimate };
            let simulation = read(params)?;
            let block = simulation.block.map(|block| match block {
                Block::Number(selector) => number(selector),
                Block::Hash(hash) => format!("hash {}", hex(hash).as_str().unwrap()).into(),
            });
            json!({"request": request(&simulation.request), "block": block})
        }
        "eth_feeHistory" => {
            let request = call_params::fee_history(params)?;
            json!({"count": request.count, "newest": number(request.newest), "percentiles": request.percentiles})
        }
        "eth_getLogs" => {
            let filter = call_params::log_filter(params)?;
            fn values<const N: usize>(values: &BTreeSet<[u8; N]>) -> Value {
                values.iter().map(hex).collect()
            }
            let topics: Vec<Value> = filter.topics.iter().map(values).collect();
            let mut out = json!({"address": values(&filter.addresses), "topics": topics});
            match filter.bounds {
                LogBounds::Hash(hash) => out["blockHash"] = hex(hash),
                LogBounds::Range(from, to) => {
                    for (name, bound) in [("from", from), ("to", to)] {
                        if let Some(bound) = bound {
                            out[name] = number(bound);
                        }
                    }
                }
            }
            out
        }
        _ => json!({"bytes": hex(call_params::raw_transaction(params)?)}),
    })
}

#[test]
fn the_simulations_fees_logs_and_raw_transactions_take_the_parameters_node115_takes() {
    let vectors: Vec<(String, Option<String>, String)> = serde_json::from_str(VECTORS).unwrap();
    let dir = std::env::temp_dir().join(format!("hl-evm-simulation-params-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let engine = NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();
    let config = HttpServerConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        serve_info: false,
        serve_evm_rpc: true,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
    let (mut wrong, mut refused) = (Vec::new(), 0);
    for (method, params, expected) in &vectors {
        let member = params.as_ref().map(|params| format!(r#","params":{params}"#)).unwrap_or_default();
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}"{member}}}"#);
        // The whole reply when #115 refuses the parameters, and what the method reads otherwise.
        let same = if expected.contains(r#""error""#) {
            refused += 1;
            let reply = http_post(server.local_addr(), "/evm", &body).unwrap().body;
            (reply == *expected).then_some(()).ok_or(reply)
        } else {
            match received(method, params.as_ref().map(|params| params.as_bytes())) {
                Ok(found) if found == serde_json::from_str::<Value>(expected).unwrap() => Ok(()),
                Ok(found) => Err(found.to_string()),
                Err(error) => Err(error.response("1")),
            }
        };
        if let Err(found) = same {
            wrong.push(format!("{body}\n  #115    {expected}\n  hl-node {found}"));
        }
    }
    server.stop();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{} of {}:\n{}", wrong.len(), vectors.len(), wrong.join("\n"));
    assert_eq!((vectors.len(), refused), (2582, 1509));
}

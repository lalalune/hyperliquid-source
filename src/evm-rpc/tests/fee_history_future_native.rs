//! The whole `eth_feeHistory` value against node #115's fee-history future `0x2a1fd20`, driven
//! from its unresumed state through the range scan, the per-block body, the reward window, the
//! chain-spec lookup and the tail with every vector growth served by target code
//! (`research/work-items/RE-011-node115-fee-history-whole-future`). Each case stores the same
//! blocks, transactions and receipts in the in-memory backend, sets the same constant base-fee
//! parameters and sends the same request. A returned native `FeeHistory` must equal the response
//! byte for byte once it is serialized by `FeeHistoryResult`; a native error or panic must map to
//! the handler's error code.
use evm_rpc::fee_history_block::{BaseFeeParams, BaseFeeParamsKind};
use evm_rpc::{
    EvmRpcServer, ExpensiveCallLimiter, FeeHistoryResult, InMemoryEvmRpcBackend, RpcBlock,
    RpcReceipt, RpcTransaction,
};
use global_constants::ChainName;

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-011-node115-fee-history-whole-future/vectors.tsv"
);

fn hex64(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

fn hex128(text: &str) -> u128 {
    u128::from_str_radix(text, 16).unwrap()
}

fn list(field: &str) -> Vec<&str> {
    if field.is_empty() {
        Vec::new()
    } else {
        field.split(',').collect()
    }
}

fn option(field: &str) -> Option<u64> {
    (field != "-").then(|| hex64(field))
}

fn tx_hash(height: u64, index: u64) -> [u8; 32] {
    let mut hash = [0xab; 32];
    hash[..8].copy_from_slice(&height.to_be_bytes());
    hash[8..16].copy_from_slice(&index.to_be_bytes());
    hash
}

/// The stored blocks of one case: `height,base,used,limit,blob_used,excess,timestamp,txs` with
/// `txs` as `price@cumulative` pairs (one prefix-0 transaction and one receipt each).
fn backend_for(blocks: &str, chain: &str) -> InMemoryEvmRpcBackend {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let params: Vec<&str> = chain.split(':').collect();
    backend.base_fee_params = BaseFeeParamsKind::Constant(BaseFeeParams {
        max_change_denominator: hex128(params[1]),
        elasticity_multiplier: hex128(params[2]),
    });
    for spec in blocks.split(';') {
        let f: Vec<&str> = spec.split(',').collect();
        assert_eq!(f.len(), 8, "{spec}");
        let height = hex64(f[0]);
        let mut tx_hashes = Vec::new();
        for (index, pair) in f[7].split('|').filter(|pair| !pair.is_empty()).enumerate() {
            let (price, cumulative) = pair.split_once('@').unwrap();
            let hash = tx_hash(height, index as u64);
            tx_hashes.push(hash);
            backend.insert_tx_and_receipt(
                RpcTransaction {
                    hash,
                    block_hash: tx_hash(height, u64::MAX),
                    block_number: height,
                    tx_index: index as u64,
                    from: [0x11; 20],
                    to: Some([0x22; 20]),
                    value: 0,
                    gas: 21_000,
                    gas_price: hex64(price).into(),
                    nonce: index as u64,
                    input: Vec::new(),
                    dynamic_fee: None,
                },
                RpcReceipt {
                    tx_hash: hash,
                    block_hash: tx_hash(height, u64::MAX),
                    block_number: height,
                    tx_index: index as u64,
                    status: 1,
                    gas_used: 0,
                    blob_gas_used: None,
                    blob_gas_price: None,
                    cumulative_gas_used: hex64(cumulative),
                    tx_type: 0,
                    logs: Vec::new(),
                },
            );
        }
        backend.insert_block(RpcBlock {
            number: height,
            hash: tx_hash(height, u64::MAX),
            parent_hash: tx_hash(height.wrapping_sub(1), u64::MAX),
            timestamp: hex64(f[6]),
            is_big_block: false,
            gas_limit: hex64(f[3]),
            gas_used: hex64(f[2]),
            base_fee_per_gas: hex64(f[1]),
            blob_gas_used: option(f[4]),
            excess_blob_gas: option(f[5]),
            tx_hashes,
            system_transactions: Vec::new(),
        });
    }
    backend
}

/// `[a,b][][c]` -> one reward row per block; `-` is no reward field.
fn rewards(field: &str) -> Option<Vec<Vec<u128>>> {
    if field == "-" {
        return None;
    }
    let inner = field.strip_prefix('[').unwrap().strip_suffix(']').unwrap();
    Some(
        inner
            .split("][")
            .map(|row| list(row).into_iter().map(hex128).collect())
            .collect(),
    )
}

fn ratios(field: &str) -> Vec<f64> {
    list(field)
        .into_iter()
        .map(|bits| f64::from_bits(hex64(bits)))
        .collect()
}

fn fee_history(backend: InMemoryEvmRpcBackend, params: &str) -> String {
    let mut server = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0));
    let request =
        format!(r#"{{"jsonrpc":"2.0","id":7,"method":"eth_feeHistory","params":{params}}}"#);
    server.handle_http_body(request.as_bytes()).1
}

#[test]
fn whole_fee_history_values_equal_the_driven_future() {
    let (mut returned, mut errors, mut panics) = (0, 0, 0);
    for line in VECTORS.lines().filter(|line| !line.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 16, "{line}");
        let name = f[1];
        // The JSON percentiles of the request must be the f64 values the future was given.
        let params = if f[5] == "-" {
            format!(r#"["0x{}","0x{}"]"#, f[2], f[3])
        } else {
            let text = f[5].strip_prefix('[').unwrap().strip_suffix(']').unwrap();
            let parsed: Vec<u64> = list(text)
                .into_iter()
                .map(|value| value.parse::<f64>().unwrap().to_bits())
                .collect();
            let native: Vec<u64> = list(f[4]).into_iter().map(hex64).collect();
            assert_eq!(parsed, native, "{name}: percentile text");
            format!(r#"["0x{}","0x{}",{}]"#, f[2], f[3], f[5])
        };
        let response = fee_history(backend_for(f[7], f[6]), &params);
        match f[8] {
            "ok" => {
                let native = FeeHistoryResult {
                    base_fee_per_gas: list(f[9]).into_iter().map(hex128).collect(),
                    gas_used_ratio: ratios(f[10]),
                    base_fee_per_blob_gas: list(f[11]).into_iter().map(hex128).collect(),
                    blob_gas_used_ratio: ratios(f[12]),
                    oldest_block: hex64(f[14]),
                    reward: rewards(f[13]),
                };
                // One body entry per block plus the tail's next-block entries.
                assert_eq!(
                    native.base_fee_per_gas.len(),
                    native.gas_used_ratio.len() + 1,
                    "{name}"
                );
                assert_eq!(
                    response,
                    format!(r#"{{"jsonrpc":"2.0","id":7,"result":{native}}}"#),
                    "{name}"
                );
                returned += 1;
            }
            "error:0x9" => {
                // Tag 9 through 0x1705060: -32602 `invalid block range` (request admission).
                assert!(response.contains(r#""code":-32602"#), "{name}: {response}");
                assert!(response.contains("invalid block range"), "{name}: {response}");
                errors += 1;
            }
            "error:0x17" => {
                // Tag 23 (0x2a20066): -32602 `invalid reward percentiles` (request admission).
                assert!(response.contains(r#""code":-32602"#), "{name}: {response}");
                assert!(response.contains("invalid reward percentiles"), "{name}: {response}");
                errors += 1;
            }
            outcome if outcome.starts_with("panic:") => {
                // The native future unwinds; the handler reports an internal error (assumption:
                // the node's response to that panic is not reconstructed).
                assert!(response.contains(r#""code":-32603"#), "{name}: {response}");
                assert!(!response.contains("\"result\""), "{name}: {response}");
                panics += 1;
            }
            outcome => panic!("{name}: unexpected native outcome {outcome}"),
        }
    }
    assert_eq!((returned, errors, panics), (22, 4, 3));
}

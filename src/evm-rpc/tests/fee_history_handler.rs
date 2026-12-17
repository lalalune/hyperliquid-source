//! `eth_feeHistory` through the handler, compared with interpreted node #115 cases: body and
//! tail vectors of `RE-011-node115-fee-history-block-entries` and reward vectors of
//! `RE-011-node115-fee-history-reward-emulation` (case names in the comments).
use evm_rpc::{
    EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock, RpcReceipt, RpcTransaction,
};
use global_constants::ChainName;

fn block(
    number: u64,
    (base, used, limit): (u64, u64, u64),
    blob_gas_used: Option<u64>,
    excess_blob_gas: Option<u64>,
    tx_hashes: Vec<[u8; 32]>,
) -> RpcBlock {
    RpcBlock {
        number,
        hash: [number as u8; 32],
        parent_hash: [number.wrapping_sub(1) as u8; 32],
        timestamp: 1_700_000_000 + number,
        is_big_block: false,
        gas_limit: limit,
        gas_used: used,
        base_fee_per_gas: base,
        blob_gas_used,
        excess_blob_gas,
        tx_hashes,
        system_transactions: Vec::new(),
    }
}

fn transaction(
    hash: [u8; 32],
    number: u64,
    index: u64,
    gas_price: u64,
    cumulative_gas_used: u64,
) -> (RpcTransaction, RpcReceipt) {
    (
        RpcTransaction {
            hash,
            block_hash: [number as u8; 32],
            block_number: number,
            tx_index: index,
            from: [0x11; 20],
            to: Some([0x22; 20]),
            value: 0,
            gas: 21_000,
            gas_price,
            nonce: index,
            input: Vec::new(),
        },
        RpcReceipt {
            tx_hash: hash,
            block_hash: [number as u8; 32],
            block_number: number,
            tx_index: index,
            status: 1,
            gas_used: 0,
            cumulative_gas_used,
            logs: Vec::new(),
        },
    )
}

fn fee_history(backend: InMemoryEvmRpcBackend, params: &str) -> String {
    let mut server = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0));
    let request =
        format!(r#"{{"jsonrpc":"2.0","id":7,"method":"eth_feeHistory","params":{params}}}"#);
    server.handle_http_body(request.as_bytes()).1
}

#[test]
fn per_block_entries_and_next_block_tail_follow_the_native_vectors() {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    // body `zero-limit-used`: ratio 7 / 0 is +infinity, serialized as null.
    backend.insert_block(block(1, (5, 7, 0), None, None, vec![]));
    // body `blob-used-max`.
    backend.insert_block(block(2, (9, 1, 2), Some(0xc0000), None, vec![]));
    // tail `blob-over-target` under the fallback parameters (8, 2). Its body entries use the
    // excess of body `excess-10x` (blob fee 0x560a) and the blob gas of `blob-used-max`.
    backend.insert_block(block(
        3,
        (0x64, 0xf, 0x1e),
        Some(0xc0000),
        Some(0x1fd6942),
        vec![],
    ));

    let response = fee_history(backend, r#"["0x3","0x3"]"#);
    let expected = concat!(
        r#"{"baseFeePerGas":["0x5","0x9","0x64","0x64"],"gasUsedRatio":[null,0.5,0.5],"#,
        r#""baseFeePerBlobGas":["0x0","0x0","0x560a","0x60cb"],"#,
        r#""blobGasUsedRatio":[0.0,1.0,1.0],"oldestBlock":"0x1"}"#
    );
    assert!(response.contains(expected), "{response}");
}

#[test]
fn rewards_follow_the_native_reward_window() {
    // reward `rounding-29`: base fee 0, prefix-0 caps 1, 2, 3 and cumulative gas 28, 29, 100.
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let hashes = [[0xa1; 32], [0xa2; 32], [0xa3; 32]];
    backend.insert_block(block(1, (0, 100, 200), None, None, hashes.to_vec()));
    for (index, (hash, (price, cumulative))) in hashes
        .into_iter()
        .zip([(1, 28), (2, 29), (3, 100)])
        .enumerate()
    {
        let (tx, receipt) = transaction(hash, 1, index as u64, price, cumulative);
        backend.insert_tx_and_receipt(tx, receipt);
    }

    let response = fee_history(backend, r#"["0x1","latest",[29,58,87]]"#);
    assert!(
        response.contains(r#""reward":[["0x2","0x3","0x3"]]"#),
        "{response}"
    );
}

#[test]
fn rewards_subtract_the_block_base_fee() {
    // reward `ties-21`: base fee 7, 21 prefix-0 caps 0x14 and cumulative gas 1..=21. Every
    // native reward is 0x14 - 7 = 0xd; a reward that ignored the base fee would be 0x14.
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let hashes: Vec<[u8; 32]> = (0..21u8).map(|index| [0xb0 + index; 32]).collect();
    backend.insert_block(block(1, (7, 21, 42), None, None, hashes.clone()));
    for (index, hash) in hashes.into_iter().enumerate() {
        let (tx, receipt) = transaction(hash, 1, index as u64, 0x14, index as u64 + 1);
        backend.insert_tx_and_receipt(tx, receipt);
    }

    let response = fee_history(backend, r#"["0x1","latest",[0,33,66,100]]"#);
    assert!(
        response.contains(r#""reward":[["0xd","0xd","0xd","0xd"]]"#),
        "{response}"
    );
}

#[test]
fn next_base_fee_overflow_is_not_a_result() {
    // tail `increase-overflow`: the native next base fee panics at eip1559/helpers.rs:125:13.
    // The response to that panic is not reconstructed; the handler reports an internal error.
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(block(
        1,
        (u64::MAX, u64::MAX, u64::MAX - 1),
        None,
        None,
        vec![],
    ));
    let response = fee_history(backend, r#"["0x1","latest"]"#);
    assert!(response.contains(r#""code":-32603"#), "{response}");
    assert!(!response.contains("baseFeePerGas"), "{response}");
}

#[test]
fn percentile_pairs_gate_weighted_rewards() {
    // At 0x2a20090 fewer than two remaining elements end validation. A final
    // 101 reaches the last row at 0x2a21075 even though its threshold exceeds total gas.
    let request = |values: &str| {
        let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
        let hashes = [[1; 32], [2; 32]];
        backend.insert_block(block(1, (0, 100, 200), None, None, hashes.to_vec()));
        for (i, hash) in hashes.into_iter().enumerate() {
            let (tx, receipt) = transaction(hash, 1, i as u64, 1 + i as u64, 50 + 50 * i as u64);
            backend.insert_tx_and_receipt(tx, receipt);
        }
        fee_history(backend, &format!(r#"[1,"latest",{values}]"#))
    };
    for (values, expected) in [
        ("[]", r#""reward":[[]]"#),
        ("[101]", r#""reward":[["0x2"]]"#),
        ("[50,101]", r#""reward":[["0x1","0x2"]]"#),
        ("[50,101,102]", r#""code":-32602"#),
        ("[50,100,99]", r#""code":-32602"#),
    ] {
        let response = request(values);
        assert!(response.contains(expected), "{values} -> {response}");
    }
}

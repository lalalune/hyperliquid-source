use crate::{evm_rpc::*, method_router::Router};
use axum::{
    body::{Body, HttpBody},
    http::{Request, StatusCode},
};
use jsonrpsee::{Methods, RpcModule};
use std::{panic::catch_unwind, sync::Arc};
use tower::ServiceExt;

const NAMES: [&str; 28] = [
    "eth_blockNumber",
    "eth_chainId",
    "eth_gasPrice",
    "eth_getBalance",
    "eth_getCode",
    "eth_getStorageAt",
    "eth_getTransactionCount",
    "eth_maxPriorityFeePerGas",
    "eth_syncing",
    "eth_bigBlockGasPrice",
    "eth_usingBigBlocks",
    "eth_call",
    "eth_estimateGas",
    "eth_feeHistory",
    "eth_getBlockByHash",
    "eth_getBlockByNumber",
    "eth_getBlockReceipts",
    "eth_getBlockTransactionCountByHash",
    "eth_getBlockTransactionCountByNumber",
    "eth_getLogs",
    "eth_getTransactionByBlockHashAndIndex",
    "eth_getTransactionByBlockNumberAndIndex",
    "eth_getTransactionByHash",
    "eth_getTransactionReceipt",
    "eth_getSystemTxsByBlockHash",
    "eth_getSystemTxsByBlockNumber",
    "net_version",
    "web3_clientVersion",
];

fn build(extra: Option<&'static str>) -> axum::routing::MethodRouter<(), Body> {
    let extra = extra.map(|name| {
        let mut module = RpcModule::new(());
        module.register_method(name, |_, _, _| 0).unwrap();
        Methods::from(module)
    });
    <Methods as Router>::router(Chain::Mainnet, Arc::new(Store::default()), extra, Config::default())
}

/// The third merge rejects a name that one of the three built-in modules already has.
#[test]
fn built_in_names_are_taken() {
    for name in NAMES {
        assert!(catch_unwind(|| drop(build(Some(name)))).is_err(), "{name}");
    }
}

#[test]
fn other_names_and_no_module_are_accepted() {
    drop(build(Some("debug_other")));
    drop(build(None));
}

/// Only POST is routed.
#[tokio::test]
async fn post_only() {
    for (method, status) in [
        ("POST", StatusCode::OK),
        ("GET", StatusCode::METHOD_NOT_ALLOWED),
        ("PUT", StatusCode::METHOD_NOT_ALLOWED),
    ] {
        let request = Request::builder().method(method).body(Body::from("text")).unwrap();
        let mut reply = build(None).oneshot(request).await.unwrap();
        assert_eq!(reply.status(), status, "{method}");
        if status == StatusCode::OK {
            assert_eq!(reply.data().await.unwrap().unwrap(), "text");
        } else {
            assert_eq!(reply.headers()["allow"], "POST");
        }
    }
}

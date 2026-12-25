//! Parameters of the 11 `/evm` methods that read blocks and transactions, against node #115 in
//! `RE-012-i11361-evm-read-params`: what the method receives, or the whole reply that refuses it.

use evm_rpc::NumberSelector;

use super::*;

const VECTORS: &str =
    include_str!("../../../../research/work-items/RE-012-i11361-evm-read-params/vectors.json");

fn hash_text(hash: [u8; 32]) -> String {
    format!("hash {}", hash.iter().map(|byte| format!("{byte:02x}")).collect::<String>())
}

fn number_text(selector: NumberSelector) -> String {
    match selector.number {
        Some(number) => format!("number {number}"),
        None => ["latest", "finalized", "safe", "earliest", "pending"][selector.raw_mode as usize].into(),
    }
}

/// What the method reads, in the words of the packet.
fn received(method: &str, params: Option<&[u8]>) -> Result<String, RpcError> {
    use state_params as read;
    Ok(match method {
        "eth_getBlockByNumber" => {
            let (number, full) = read::number_and_full(params)?;
            format!("{}, full {}", number_text(number), u8::from(full))
        }
        "eth_getBlockByHash" => {
            let (hash, full) = read::hash_and_full(params)?;
            format!("{}, full {}", hash_text(hash), u8::from(full))
        }
        "eth_getBlockReceipts" => match read::block(params)? {
            read::Block::Number(number) => number_text(number),
            read::Block::Hash(hash) => hash_text(hash),
        },
        "eth_getTransactionByBlockNumberAndIndex" => {
            let (number, index) = read::number_and_index(params)?;
            format!("{}, index {index}", number_text(number))
        }
        "eth_getTransactionByBlockHashAndIndex" => {
            let (hash, index) = read::hash_and_index(params)?;
            format!("{}, index {index}", hash_text(hash))
        }
        "eth_getBlockTransactionCountByNumber" | "eth_getSystemTxsByBlockNumber" => {
            number_text(read::number(params)?)
        }
        _ => hash_text(read::hash(params)?),
    })
}

#[test]
fn the_block_and_transaction_reads_take_the_parameters_node115_takes() {
    let vectors: Vec<(String, Option<String>, String)> = serde_json::from_str(VECTORS).unwrap();
    let dir = std::env::temp_dir().join(format!("hl-evm-read-params-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let engine = NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();
    let config = HttpServerConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        serve_info: false,
        serve_evm_rpc: true,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
    let mut wrong = Vec::new();
    for (method, params, expected) in &vectors {
        let member = params.as_ref().map(|params| format!(r#","params":{params}"#)).unwrap_or_default();
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}"{member}}}"#);
        let reply = http_post(server.local_addr(), "/evm", &body).unwrap().body;
        let found = match received(method, params.as_ref().map(|params| params.as_bytes())) {
            // The server also has to take them. It has no blocks: null or an unknown height.
            Ok(found) if !reply.contains("Invalid params") => found,
            _ => reply,
        };
        if found != *expected {
            wrong.push(format!("{body}\n  #115    {expected}\n  hl-node {found}"));
        }
    }
    server.stop();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{} of {}:\n{}", wrong.len(), vectors.len(), wrong.join("\n"));
}

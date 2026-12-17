use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;
use evm::EvmAccountRecord;
#[path = "../../../src/evm-rpc/src/storage_named.rs"]
mod storage_named;
use storage_named::{storage_named_fields, FieldError::*};
fn main() {
    let names = ["address", "index", "blockId", "block_id", "other"];
    let mut checks = 0;
    // Exhaust all 5-name sequences up to length 5, with identity-bearing values.
    for len in 0..=5 {
        for mut code in 0..5usize.pow(len) {
            let mut fields = Vec::new();
            for position in 0..len { fields.push((names[code % 5].to_string(), position)); code /= 5; }
            let mut seen = [None; 3];
            let mut failure = None;
            for (name, value) in &fields {
                let category = match name.as_bytes() {
                    b"address" => 0, b"index" => 1, b"blockId" | b"block_id" => 2, _ => continue,
                };
                if seen[category].is_some() {
                    failure = Some([DuplicateAddress, DuplicateIndex, DuplicateBlock][category]); break;
                }
                seen[category] = Some(value);
            }
            let expected = if let Some(e) = failure { Err(e) }
                else if seen[0].is_none() { Err(MissingAddress) }
                else if seen[1].is_none() { Err(MissingIndex) }
                else { Ok((seen[0].unwrap(), seen[1].unwrap(), seen[2])) };
            assert_eq!(storage_named_fields(&fields), expected, "{fields:?}"); checks += 1;
        }
    }
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let addr = [0x22; 20]; let mut slot = [0;32]; slot[31] = 5;
    let mut value = [0;32]; value[31] = 0x99;
    backend.state.set_account(addr, EvmAccountRecord { nonce: 0, balance: 0, code_hash: [0;32] });
    backend.state.sstore(addr, slot, value);
    let mut server = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2,2,5.0,5.0));
    let address = format!("\"address\":\"0x{}\"", "22".repeat(20));
    let index = "\"index\":\"0x5\"";
    let mut requests = 0;
    let mut check = |body: String, valid: bool| {
        let request = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getStorageAt\",\"params\":{body}}}");
        let (_, result) = server.handle_http_body(request.as_bytes());
        if valid { assert!(result.contains(&format!("\"result\":\"0x{}99\"", "00".repeat(31))), "{request}: {result}"); }
        else { assert!(result.contains("\"code\":-32602"), "{request}: {result}"); }
        requests += 1;
    };
    for block in ["", ",\"blockId\":null", ",\"block_id\":null", ",\"blockId\":\"latest\"", ",\"block_id\":\"0x1\""] {
        check(format!("{{{address},{index}{block}}}"), true);
        check(format!("{{{index},{address}{block},\"ignored\":{{\"deep\":[null,true,1]}}}}"), true);
    }
    for bad in ["", "\"address\":null", "\"index\":null", "\"Address\":null", "\"index\":\"bad\""] {
        check(format!("{{{bad}}}"), false);
    }
    for duplicate in [address.clone(), index.to_string(), "\"blockId\":null,\"block_id\":null".into(), "\"block_id\":null,\"blockId\":\"latest\"".into(), "\"blockId\":null,\"blockId\":null".into()] {
        check(format!("{{{address},{index},{duplicate}}}"), false);
    }
    for block in ["true", "0", "[]", "{}", "\"invalid\""] {
        check(format!("{{{address},{index},\"blockId\":{block}}}"), false);
    }
    // Case and near-spelling changes are ignored, never aliases.
    for field in ["Address", "INDEX", "Index", "blockID", "block-id", "block_id "] {
        check(format!("{{{address},{index},\"{field}\":false}}"), true);
    }
    check(format!("[\"0x{}\",\"0x5\"]", "22".repeat(20)), true);
    println!("{checks} field-sequence controls; {requests} complete RPC request checks passed");
}

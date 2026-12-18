use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;
fn query(slot_json: &str, slot: [u8;32]) -> String {
    let addr=[0x12;20];
    let mut backend=InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let mut value=[0u8;32];value[0]=0x95;value[31]=0x71;
    backend.state.sstore(addr,slot,value);
    let mut server=EvmRpcServer::new(backend,ExpensiveCallLimiter::new(100,100,100.0,100.0));
    let request=format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getStorageAt","params":["0x{}",{},"latest"]}}"#,"12".repeat(20),slot_json);
    server.handle_http_body(request.as_bytes()).1
}
fn accepted(json:&str, slot:[u8;32]) {
    let answer=query(json,slot);
    assert!(answer.contains(&format!("95{}71","00".repeat(30))),"{json}: {answer}");
}
fn rejected(json:&str) {
    let answer=query(json,[0;32]);
    assert!(answer.contains("-32602"),"{json}: {answer}");
}
fn array(items:&[String])->String {format!("[{}]",items.join(","))}
#[test]
fn unsigned_scalars() {
    for n in [0,1,255,256,65535,65536,1<<32,1<<53,(1<<53)+1,1<<63,u64::MAX] {
        let mut slot=[0;32];slot[24..].copy_from_slice(&n.to_be_bytes());
        accepted(&n.to_string(),slot);
        accepted(&format!("\"{n}\""),slot);
    }
    for bit in 0..64 {
        let n=1u64<<bit;let mut slot=[0;32];slot[31-bit/8]=1<<(bit%8);
        accepted(&n.to_string(),slot);
    }
}
#[test]
fn numeric_kind_boundaries() {
    for json in ["-0","-1","-9223372036854775808","18446744073709551616","340282366920938463463374607431768211455","0.0","1.0","1e0","1E+0","0e99","18446744073709551615.0","true","false","null","{}"] {rejected(json);}
    let mut slot=[0;32];slot[23]=1;
    accepted("\"18446744073709551616\"",slot);
}
#[test]
fn fixed_byte_arrays() {
    for value in 0..=255u8 {accepted(&array(&vec![value.to_string();32]),[value;32]);}
    for index in 0..32 {
        let mut slot=[0;32];slot[index]=0x80;
        accepted(&array(&slot.iter().map(u8::to_string).collect::<Vec<_>>()),slot);
    }
    let slot=std::array::from_fn(|i| (i*7+3) as u8);
    accepted(&array(&slot.iter().map(u8::to_string).collect::<Vec<_>>()),slot);
}
#[test]
fn array_length_and_type_boundaries() {
    for len in [0,1,20,31,33,64] {rejected(&array(&vec!["0".into();len]));}
    for index in 0..32 {
        for bad in ["256","18446744073709551615","18446744073709551616","-1","-0","0.0","1e0","true","null","\"0\"","[]","{}"] {
            let mut values=vec!["0".into();32];values[index]=bad.into();rejected(&array(&values));
        }
    }
    // A malformed 33rd element does not turn an overlong fixed array into success.
    let mut values=vec!["0".into();32];values.push("null".into());rejected(&array(&values));
}

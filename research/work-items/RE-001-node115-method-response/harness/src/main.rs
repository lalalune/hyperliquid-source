#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[tokio::main]
async fn main() {
    let m = rpc::module(rpc::State { balance: Default::default(), code: Default::default(), block: Default::default(), receipts: vec![], transactions: vec![], logs: vec![], fees: Default::default() });
    let mut v = Vec::new(); rpc::names(&mut v, std::env::args().collect()); println!("{:?} {}", v, rpc::io::boxed(std::io::Error::last_os_error()));
    let id = || jsonrpsee_types::Id::Number(std::env::args().count() as u64);
    println!("{}", rpc::refuse::code(id(), jsonrpsee_types::ErrorCode::ServerIsBusy).to_json().get());
    println!("{}", rpc::refuse::object(id(), jsonrpsee_types::ErrorObject::owned(1, "a", Some(2))).to_json().get());
    let n = std::env::args().count() as u64;
    let e = match n { 1 => rpc::refuse::RpcError::Busy, 2 => rpc::refuse::RpcError::Range { from: n, to: 2 * n }, 3 => rpc::refuse::RpcError::Unsupported(v.remove(0)), _ => rpc::refuse::RpcError::Params(v.remove(0), 7) };
    println!("{}", rpc::refuse::request(id(), e).to_json().get());
    for a in std::env::args() { if let Ok((r, _)) = m.raw_json_request(&a, 1).await { println!("{}", r.get()); } }
}

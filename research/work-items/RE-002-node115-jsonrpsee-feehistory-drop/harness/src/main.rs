#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;
use alloy_rpc_types_eth::FeeHistory;
use jsonrpsee_types::ResponsePayload;

// Drops ResponsePayload<FeeHistory> outside main so its drop glue stays a separate function.
fn dropper(p: ResponsePayload<'static, FeeHistory>) { drop(p) }

fn main() {
    let p: ResponsePayload<'static, FeeHistory> = black_box(ResponsePayload::success(FeeHistory::default()));
    black_box(dropper as fn(ResponsePayload<'static, FeeHistory>));
    drop(black_box(p));
}

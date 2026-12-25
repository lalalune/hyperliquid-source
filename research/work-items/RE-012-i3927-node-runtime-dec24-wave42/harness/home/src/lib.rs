//! The library crate that owns the cache.
pub mod gossip_rpc;
pub mod maps;
mod more;

pub fn run() {
    use std::hint::black_box as bb;
    bb(gossip_rpc::GossipRpc::retain_client as fn(_, _));
    more::run();
    bb(maps::other as fn(_, _, _) -> _);
    bb(maps::first as fn(_) -> _);
}

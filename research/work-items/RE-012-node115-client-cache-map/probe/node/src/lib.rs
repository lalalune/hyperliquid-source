//! The client block cache of node #115 and unrelated users of the same map.
unsafe extern "Rust" {
    fn release(p: *mut u8, kind: u32);
}

pub mod gossip_rpc;
pub mod maps;

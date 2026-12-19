//! Types for the node-runtime bundle serializers of node 115 (issue 3911).
use primitive_types::H160;
use serde::Serialize;
use std::sync::atomic::AtomicU64;

/// SignedActionBundle of src/node-runtime peer_sync/mempool.rs as the MessagePack writers of
/// 0x53cad70 and 0x53cb060 see it: the broadcaster is written by impl-serde 0.4.0
/// (to_hex_raw into a zeroed 42-byte buffer), the H160 serializer of fixed-hash.
/// Field offsets in the node: Vec at +0, nonce at +0x18, broadcaster at +0x20.
/// Both writers load the nonce only after the key "broadcaster_nonce" is written; with a plain
/// u64 rustc hoists the load above that call (414 and 781 bytes). So the struct is not Freeze
/// in the node: some field holds an UnsafeCell. An atomic nonce reproduces both bodies; a
/// Cell<u64> or another interior-mutable field would compile alike, so the exact type is open.
#[derive(Serialize)]
pub struct SignedActionBundle<A> {
    pub signed_actions: Vec<A>,
    pub broadcaster: H160,
    pub broadcaster_nonce: AtomicU64,
}

/// Stand-in element. The node element (a signed action) is serialized by the out-of-line
/// collect_seq callees 0x52a3940 and 0x5283290; it is not reconstructed here.
#[derive(Serialize)]
pub struct ElementStandIn {
    pub action: Vec<u8>,
    pub nonce: u64,
    pub signer: H160,
}

//! ThinLTO roots for the real runtime serializers. Only the action body is opaque.
#[path = "../../../src/node-runtime/src/peer_sync/mempool/record.rs"]
#[allow(dead_code)]
mod record;
use record::*;
use serde::{Serialize, Serializer};

pub struct Action {
    pub tag: u64,
    pub payload: [u64; 29],
}
impl Serialize for Action {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        (self.tag, &self.payload).serialize(s)
    }
}

#[unsafe(no_mangle)]
fn record(
    out: &mut serde_json::Serializer<&mut Vec<u8>>,
    row: &Record<'_, Action>,
) -> serde_json::Result<()> {
    row.serialize(out)
}
#[unsafe(no_mangle)]
fn signature(
    out: &mut serde_json::Serializer<&mut Vec<u8>>,
    row: &Signature,
) -> serde_json::Result<()> {
    row.serialize(out)
}
#[unsafe(no_mangle)]
fn item(
    out: &mut serde_json::Serializer<&mut Vec<u8>>,
    row: &SignedAction<Action>,
) -> serde_json::Result<()> {
    row.serialize(out)
}
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

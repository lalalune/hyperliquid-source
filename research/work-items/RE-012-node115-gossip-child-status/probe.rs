use node_runtime::gossip_rpc::{ChildPeerStatuses, PeerConnectionStatus};
use serde::Serialize;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[unsafe(no_mangle)]
pub fn compact(
    value: &ChildPeerStatuses,
    writer: &mut serde_json::Serializer<&mut Vec<u8>>,
) -> serde_json::Result<()> {
    value.serialize(writer)
}

#[unsafe(no_mangle)]
pub fn equal(left: &ChildPeerStatuses, right: &ChildPeerStatuses) -> bool {
    left == right
}

#[unsafe(no_mangle)]
pub fn append_status(rows: &mut Vec<PeerConnectionStatus>, value: &PeerConnectionStatus) {
    rows.extend_from_slice(&[*value, *value]);
}
#[unsafe(no_mangle)]
pub fn pretty(
    value: &ChildPeerStatuses,
    writer: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>,
) -> serde_json::Result<()> {
    value.serialize(writer)
}

#[unsafe(no_mangle)]
pub fn named(
    value: &ChildPeerStatuses,
    writer: &mut rmp_serde::Serializer<
        &mut Vec<u8>,
        rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>,
    >,
) -> Result<(), rmp_serde::encode::Error> {
    value.serialize(writer)
}

use node_runtime::stream_msg::VisorAbciState;
#[unsafe(no_mangle)]
pub fn visor_compact(
    value: &VisorAbciState,
    writer: &mut serde_json::Serializer<&mut Vec<u8>>,
) -> serde_json::Result<()> {
    value.serialize(writer)
}

#[unsafe(no_mangle)]
pub fn visor_pretty(
    value: &VisorAbciState,
    writer: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>,
) -> serde_json::Result<()> {
    value.serialize(writer)
}

#[unsafe(no_mangle)]
pub fn visor_named(
    value: &VisorAbciState,
    writer: &mut rmp_serde::Serializer<
        &mut Vec<u8>,
        rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>,
    >,
) -> Result<(), rmp_serde::encode::Error> {
    value.serialize(writer)
}

// The node grows vectors of both byte and word elements. Keep both
// layouts live at the common RawVec growth boundary.
#[unsafe(no_mangle)]
pub fn visor_append_height(heights: &mut Vec<u64>, state: &VisorAbciState) {
    heights.extend_from_slice(&[state.initial_height, state.height]);
}

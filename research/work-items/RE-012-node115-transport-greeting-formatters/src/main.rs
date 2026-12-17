//! Keep the two concrete field methods reached through TcpGreeting's Debug tables.
#![forbid(unsafe_code)]
use core::{fmt::Debug, hint::black_box};
use net_utils::gossip::{BroadcastGroup, TcpId};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box([BroadcastGroup::fmt as *const (), TcpId::fmt as *const ()]);
}

#[test]
fn greeting_field_values() {
    use net_utils::gossip::TcpGreeting;
    for (broadcast_group, expected) in [
        (BroadcastGroup::Default, "Default"),
        (BroadcastGroup::SplitClientBlocks, "SplitClientBlocks"),
    ] {
        let greeting = TcpGreeting {
            send_abci: true,
            broadcast_group,
            id: TcpId::Live,
        };
        assert_eq!(
            format!("{greeting:?}"),
            format!("TcpGreeting {{ send_abci: true, broadcast_group: {expected}, id: Live }}")
        );
    }
}

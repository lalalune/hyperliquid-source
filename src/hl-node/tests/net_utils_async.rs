use std::net::Ipv4Addr;

#[test]
fn net_utils_async_features_are_linked_and_functional() {
    // channels feature
    let (tx, rx) = net_utils::channel::unbounded::<u64>();
    assert!(tx.send(115));
    drop(rx);
    assert!(!tx.send(116));

    // async-tcp feature
    assert_eq!(net_utils::tcp::admission::MAX_CONNECTIONS_PER_PEER, 2);
    assert_eq!(net_utils::tcp::admission::EXEMPT_PEER, Ipv4Addr::LOCALHOST);

    // peer-stream feature
    assert!(std::mem::size_of::<net_utils::tcp::peer::Disconnect>() > 0);

    // tcp-client feature: the async client type is compiled for hl-node.
    assert!(std::mem::size_of::<net_utils::tcp::client::Client>() > 0);

    // tcp-reports feature: the writer-overlap delay report is exported.
    let _report = net_utils::write_delay_report;

    // profiled-lock feature: the per-minute lock counter is compiled.
    assert!(std::mem::size_of::<net_utils::rw_lock::minute::MinuteCounter>() > 0);
}

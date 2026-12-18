#[inline(never)]
pub fn tree(rows: Vec<(NodeIp, PeerConnectionStatus)>) -> std::collections::BTreeMap<NodeIp, PeerConnectionStatus> {
    rows.into_iter().collect()
}

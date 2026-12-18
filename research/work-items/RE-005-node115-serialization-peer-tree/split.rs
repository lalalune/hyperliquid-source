
#[inline(never)]
pub fn split(tree: &mut BTreeMap<NodeIp, PeerConnectionStatus>, k: &NodeIp) -> BTreeMap<NodeIp, PeerConnectionStatus> {
    tree.split_off(k)
}

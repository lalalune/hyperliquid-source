//! A peer is good when it answers a gossip RPC request and accepts a stream connection.
use crate::gossip_rpc_client::{NodeError, gossip_rpc_request};
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, SocketAddr};
use up::{gossip::{GossipRpcRequest, GossipRpcResponse}, tcp::Stream};

/// `NodeError::U52` stands for the variant with tag 0x34. A timeout and a connection error give the same one.
pub async fn verify_peer(ip: Ipv4Addr) -> Result<(), NodeError> {
    unread(gossip_rpc_request(&{ ip }, GossipRpcRequest::Peers).await?);
    let address = SocketAddr::from((ip, 4001));
    up::lu::transfer(Stream::connect(address), 5.0, "verify_peer").await.map_err(|_| NodeError::U52)?.map_err(|_| NodeError::U52)?;
    Ok(())
}
/// Build device: the unread response is held in a larger value whose other part is never written.
pub fn unread(response: GossipRpcResponse) -> (GossipRpcResponse, MaybeUninit<u64>) { (response, MaybeUninit::uninit()) }
/// Build device: a user that awaits the check twice, so that it stays a function.
pub async fn verified(ip: Ipv4Addr) -> usize {
    let first = verify_peer(ip).await.is_ok();
    up::async_sleep_retry::sleep_seconds(1.5).await;
    first as usize + verify_peer(Ipv4Addr::LOCALHOST).await.is_ok() as usize
}

//! Ask one peer for gossip data over the RPC port.
use up::gossip::{GossipRpcRequest, GossipRpcResponse};
use up::tcp::Stream;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use up::async_sleep_retry::AsyncSleepRetry;

/// The node's error is 72 bytes. Tags 0x2f and 0x44 are observed; the other variants stand in for it.
macro_rules! errors { ($($n:ident)*) => { #[derive(Debug)] pub enum NodeError { $($n,)* Gossip(String), U48([u64; 8]), U49([u8; 20]), U50, U51, U52, U53, U54, U55, U56, U57, U58, U59, U60, U61, U62, U63, U64, U65, U66, U67 } } }
errors!(U0 U1 U2 U3 U4 U5 U6 U7 U8 U9 U10 U11 U12 U13 U14 U15 U16 U17 U18 U19 U20 U21 U22 U23 U24 U25 U26 U27 U28 U29 U30 U31 U32 U33 U34 U35 U36 U37 U38 U39 U40 U41 U42 U43 U44 U45 U46);

pub fn exchange<'a>(ip: &'a Ipv4Addr, request: &'a GossipRpcRequest) -> impl Future<Output = Result<GossipRpcResponse, NodeError>> + 'a {
    async move {
        let address = SocketAddr::new(IpAddr::V4(*ip), 4002);
        let mut stream = AsyncSleepRetry { operation: || Stream::connect(address), description: &format!("rpc connect {address}"), kind: 11, seconds: 2.0 }
            .forever(|_| {})
            .await;
        stream
            .write_bincode(request, false, "send gossip rpc request")
            .await
            .map_err(|error| NodeError::Gossip(format!("request err: {error}")))?;
        let limit = request.response_limit();
        let blocking = limit >= 100_000_000;
        stream
            .read_bincode(true, &format!("gossip response from {}", *ip), limit, blocking)
            .await
            .map_err(|error| NodeError::Gossip(format!("request err: {error}")))
    }
}
/// One request within ten seconds. A timeout is reported like a failed request.
pub async fn gossip_rpc_request(ip: &Ipv4Addr, request: GossipRpcRequest) -> Result<GossipRpcResponse, NodeError> {
    up::lu::transfer(exchange(ip, &request), 10.0, "gossip_rpc_request").await.map_err(|error| NodeError::Gossip(format!("request err: {error}")))?
}

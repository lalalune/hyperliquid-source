//! Other users of the stream operations.
use anyhow::Result;
use up::gossip::{GossipRpcRequest, TcpGreeting};
use up::tcp::Stream;
use std::net::SocketAddr;
pub async fn greet(address: SocketAddr, greeting: &TcpGreeting) -> Result<TcpGreeting> {
    let mut stream = up::lu::connect(async { Stream::connect(address).await }, 3.0, "greet").await??;
    stream.write_bincode(greeting, false, "send tcp greeting").await?;
    stream.read_bincode(true, "recv tcp greeting", 1000, false).await
}
pub async fn serve(stream: &mut Stream, greeting: &TcpGreeting) -> Result<GossipRpcRequest> {
    if stream.read_bincode::<TcpGreeting>(true, "first", 1000, false).await? != *greeting { stream.write_bincode(greeting, true, "again").await?; }
    Ok(GossipRpcRequest::Peers)
}
pub async fn relay(addresses: [SocketAddr; 2]) -> Result<Vec<u8>> {
    let mut a = Stream::connect(addresses[0]).await?;
    up::async_sleep_retry::sleep_seconds(1.5).await;
    let mut b = Stream::connect(addresses[1]).await?;
    a.write_timed(b"x", up::tcp::ChunkTimeout::of(2.0)).await?;
    b.write_timed(b"hello", up::tcp::ChunkTimeout::of(3.0)).await?;
    Ok(vec![b.read_bincode::<TcpGreeting>(true, "b", 1000, false).await?.0 as u8])
}
pub async fn pause(times: u32, seconds: f64) { for _ in 0..times { up::async_sleep_retry::sleep_seconds(seconds).await; } }

/// Bytes that one request takes on the wire.
pub fn request_bytes(request: &GossipRpcRequest, blocking: bool) -> usize { up::codec::encode(request, blocking, "size").len() }
/// Whether stored bytes hold a response.
pub fn stored_response(bytes: &[u8], blocking: bool) -> bool { up::codec::decode::<up::gossip::GossipRpcResponse>(bytes, 1000, blocking, "stored").is_ok() }
/// Ask one peer for its status and then for its peers.
pub async fn survey(ip: std::net::Ipv4Addr) -> usize {
    let height = match crate::gossip_rpc_client::gossip_rpc_request(&ip, GossipRpcRequest::Status).await { Ok(up::gossip::GossipRpcResponse::Status(Some(status))) => status.heights[0] as usize, _ => 0 };
    match crate::gossip_rpc_client::gossip_rpc_request(&ip, GossipRpcRequest::Peers).await { Ok(up::gossip::GossipRpcResponse::Peers(peers)) => peers.len() + height, _ => height }
}
/// Send a note and read the head and first bytes of the answer.
pub async fn probe(address: SocketAddr, note: Option<String>) -> Result<usize> {
    let mut stream = Stream::connect(address).await?;
    stream.write_timed(note.as_deref().unwrap_or("note").as_bytes(), up::tcp::ChunkTimeout::of(3.0)).await?;
    let (length, _) = up::lu::transfer(stream.read_header(), 40.0, "head").await??;
    let mut bytes = [0; 8];
    Ok(length as usize + up::lu::transfer(stream.read_exact(&mut bytes), 20.0, "bytes").await??)
}

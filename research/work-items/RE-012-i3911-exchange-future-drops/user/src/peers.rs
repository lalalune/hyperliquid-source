//! Other users of the stream operations.
use anyhow::Result;
use up::gossip::{GossipRpcRequest, TcpGreeting};
use up::tcp::Stream;
use std::net::SocketAddr;
pub async fn greet(address: SocketAddr, greeting: &TcpGreeting) -> Result<TcpGreeting> {
    let mut stream = up::lu::connect(Stream::connect(address), 3.0, "greet").await??;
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

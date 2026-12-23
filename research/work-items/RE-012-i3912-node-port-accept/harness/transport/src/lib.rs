//! Stands for the crate that owns the stream. The node reaches its constructor through the GOT,
//! so it is a plain function of another crate. The generic one in src/net-utils would be
//! instantiated next to the caller and called directly.
use std::net::Ipv4Addr;

pub struct Stream(#[allow(dead_code)] net_utils::tcp::asynchronous::Stream);

impl Stream {
    pub fn new(socket: tokio::net::TcpStream, ip: Ipv4Addr, port: u16) -> Self {
        Self(net_utils::tcp::asynchronous::Stream::new(socket, ip, port))
    }
}

//! The stream and its four recorders. #115 names this module in net_utils/src/tcp/tcp_stream.rs.
use crate::keys::Direction;
use crate::lz4_stats::Compression;
use crate::traffic_recorder::Traffic;
use std::net::Ipv4Addr;

/// 32 bytes with a drop function, for Tokio's TcpStream.
pub struct Socket(pub [u64; 3], pub Box<u64>);

pub struct Stream {
    inner: Socket,
    traffic_in: Traffic,
    traffic_out: Traffic,
    lz4_in: Compression,
    port: u16,
    lz4_out: Compression,
}

impl Stream {
    pub fn new(inner: Socket, ip: Ipv4Addr, port: u16) -> Self {
        Self {
            traffic_in: Traffic::get(Direction::In, ip, port),
            traffic_out: Traffic::get(Direction::Out, ip, port),
            lz4_in: Compression::get(Direction::In, ip, port),
            port,
            lz4_out: Compression::get(Direction::Out, ip, port),
            inner,
        }
    }
}

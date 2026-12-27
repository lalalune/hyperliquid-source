//! #115 0x5a6a640. The RPC timer encloses connect, write and read.
//! The bootstrap caller has its own deadline and error at 0x5a84156.

use super::{Client, ClientBlocksError, GossipRpcRequest, NodeError, SocketAddrV4, rpc_error};
use crate::peer_sync::BootstrapReply;
use net_utils::tcp::{read_frame, write_bincode_frame};
use std::{
    io::{self, Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

pub(super) const RPC_TIMEOUT: Duration = Duration::from_secs(10);

struct Request {
    socket: TcpStream,
    deadline: Instant,
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

// Each partial transfer uses the remainder of the same budget.
impl Read for Request {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket
            .set_read_timeout(Some(remaining(self.deadline)?))?;
        self.socket.read(buf)
    }
}

impl Write for Request {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        self.socket.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

type Blocks = Result<Vec<Client>, ClientBlocksError>;

fn exchange(
    mut connect: impl FnMut(Duration) -> io::Result<TcpStream>,
    port: u16,
    first: u64,
    last: u64,
    deadline: Instant,
) -> Result<Option<Blocks>, NodeError> {
    let req = GossipRpcRequest::ClientBlocks {
        start_height: first,
        end_height: last,
    };
    let limit = req.response_limit();
    // INFERRED #115 RE-012-peer-ingress. A failed dial at 0x5a6b1cf
    // sleeps for two seconds (0x5a6aac5, 0x5a6b33a) and loops through
    // 0x5a6b16b under the same timer. Never repeat a connected request.
    let socket = loop {
        let left = remaining(deadline).map_err(rpc_error)?;
        if let Ok(socket) = connect(left) {
            break socket;
        }
        std::thread::sleep(remaining(deadline).map_err(rpc_error)?.min(Duration::from_secs(2)));
    };
    let _ = socket.set_nodelay(true);
    let mut client = Request { socket, deadline };
    write_bincode_frame(&mut client, req, port).map_err(rpc_error)?;
    let (body, _) = read_frame(&mut client, limit, limit).map_err(rpc_error)?;
    super::decode_block_reply(&body, limit)
}

pub(super) fn timeout() -> NodeError {
    rpc_error("request err: lu::timeout gossip_rpc_request: deadline has elapsed")
}

pub fn query_client_blocks(
    addr: SocketAddrV4,
    start_round: u64,
    end_round: u64,
) -> Result<Blocks, NodeError> {
    let deadline = Instant::now() + RPC_TIMEOUT;
    let connect = |limit| TcpStream::connect_timeout(&addr.into(), limit);
    match exchange(connect, addr.port(), start_round, end_round, deadline) {
        Err(_) if Instant::now() >= deadline => Err(timeout()),
        result => result?.ok_or_else(|| rpc_error("expected client blocks response")),
    }
}

/// A decoded reply for a different request and a peer-side rejection
/// have the same effect at 0x5a83b30 and 0x5a839d0.
pub fn query_bootstrap_blocks(
    addr: SocketAddrV4,
    first: u64,
    last: u64,
    budget: Duration,
) -> Result<BootstrapReply, NodeError> {
    let connect = |limit| TcpStream::connect_timeout(&addr.into(), limit);
    query_bootstrap_blocks_with(connect, addr.port(), first, last, budget)
}

/// The same request on a socket that the caller connects, for a node that has
/// to be known by its address. Each dial gets the remaining time and must
/// use the same local address. Only a failed connection can be retried.
pub fn query_bootstrap_blocks_with(
    connect: impl FnMut(Duration) -> io::Result<TcpStream>,
    port: u16,
    first: u64,
    last: u64,
    budget: Duration,
) -> Result<BootstrapReply, NodeError> {
    let deadline = Instant::now() + budget.min(RPC_TIMEOUT);
    match exchange(connect, port, first, last, deadline) {
        Ok(Some(Ok(rows))) => Ok(BootstrapReply::Blocks(rows)),
        Ok(Some(Err(_)) | None) => Ok(BootstrapReply::Rejected),
        Err(_) if Instant::now() >= deadline => {
            if budget < RPC_TIMEOUT {
                Ok(BootstrapReply::Timeout(
                    "lu::timeout node_bootstrap_query: deadline has elapsed".into(),
                ))
            } else {
                Err(timeout())
            }
        }
        Err(error) => Err(error),
    }
}

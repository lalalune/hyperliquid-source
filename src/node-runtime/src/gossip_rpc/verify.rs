//! The two consecutive waits at #115 0x2ae0920. See RE-012-node115-gossip-verify-peer.
use super::{GossipRpcRequest, Ipv4Addr, NodeError, SocketAddrV4, decode_block_reply, query};
use crate::NodePort;
use bincode_fork::{encode_to_vec, standard};
use std::{fmt::Display, future::poll_fn, pin::pin, task::Poll, time::Duration};

// At 0x2b6a979 and 0x2ae0e9e the timer only gets polled after Pending.
// Dropping the losing future also cancels an in-flight connect or transfer.
async fn before<T>(
    operation: impl Future<Output = T>,
    deadline: impl Future<Output = ()>,
) -> Option<T> {
    let mut operation = pin!(operation);
    let mut deadline = pin!(deadline);
    poll_fn(|cx| match operation.as_mut().poll(cx) {
        Poll::Ready(value) => Poll::Ready(Some(value)),
        Poll::Pending => deadline.as_mut().poll(cx).map(|()| None),
    })
    .await
}

fn request_error(error: impl Display) -> NodeError {
    NodeError::GossipRpc(format!("request err: {error}"))
}

/// Check a gossip peer during admission or on a periodic verification tick.
///
/// Supply a fresh connection per dial, the transport's framed writer and
/// reader, and a monotonic timer. The reader must enforce the supplied limit
/// on wire length and decompression capacity before allocating. Its arguments
/// after the stream are header timing, description and byte limit.
pub async fn verify_peer<S, E: Display, Timer: Future<Output = ()>>(
    ip: Ipv4Addr,
    mut connect: impl AsyncFnMut(SocketAddrV4) -> Result<S, E>,
    mut write: impl AsyncFnMut(&mut S, &[u8], Option<Duration>) -> Result<(), E>,
    mut read: impl AsyncFnMut(&mut S, bool, &str, u64) -> Result<Vec<u8>, E>,
    sleep: impl Fn(Duration) -> Timer,
) -> Result<(), NodeError> {
    let exchange = async {
        let address = SocketAddrV4::new(ip, NodePort::GossipRpc.port());
        // 0x2b69f80 initializes the loop bound to usize::MAX. Only connect
        // failures retry. The same outer deadline covers all of the sleeps.
        let mut stream = loop {
            match connect(address).await {
                Ok(stream) => break stream,
                Err(error) => {
                    // #115 releases the dial error after timer cleanup on
                    // both resume (0x2b6a33e) and cancellation (0x2aaed72).
                    sleep(Duration::from_secs(2)).await;
                    drop(error);
                }
            }
        };
        let request = GossipRpcRequest::Peers;
        let limit = request.response_limit();
        let payload = encode_to_vec(request, standard()).map_err(request_error)?;
        // 0x2b6a66b sets None. The adjacent 60.0 is inactive.
        write(&mut stream, &payload, None)
            .await
            .map_err(request_error)?;
        let description = format!("gossip response {ip}");
        let body = read(&mut stream, true, &description, limit)
            .await
            .map_err(request_error)?;
        // 0x2b6aae2 rejects just the decoder error. 0x2ae0b47 discards
        // every other reply, including a well-formed ClientBlocks rejection.
        decode_block_reply(&body, limit)
            .map(|_| ())
            .map_err(|error| match error {
                NodeError::GossipRpc(message) => {
                    request_error(format_args!("TcpRead::bincode err: {message}"))
                }
                other => other,
            })
    };
    before(exchange, sleep(query::RPC_TIMEOUT))
        .await
        .ok_or_else(query::timeout)??;

    // No greeting or RPC on this second socket. Both errors converge on
    // 0x34 (PeerTimeout), and success drops the new stream at 0x2ae10c2.
    let address = SocketAddrV4::new(ip, NodePort::Gossip.port());
    match before(connect(address), sleep(Duration::from_secs(5))).await {
        Some(Ok(_)) => Ok(()),
        Some(Err(_)) | None => Err(NodeError::PeerTimeout),
    }
}

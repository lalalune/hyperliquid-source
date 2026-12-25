//! INFERRED #115 RE-012-peer-ingress. Answer only the return checks made
//! by verify_peer (0x2ae0920). No gossip relay, state, or listening by default.
//! The owner drops the runtime, listeners and in-flight RPCs when this
//! peer's attempt or stream ends.

use net_utils::{GossipRpcRequest, GossipRpcResponse, tcp::asynchronous::Stream};
use node_runtime::{
    NodePort,
    gossip_rpc::{GossipLimits, REQUEST_LIMIT},
};
use std::{io, net::Ipv4Addr, time::Duration};
use tokio::{
    net::TcpListener,
    runtime::{Builder, Runtime},
    time::timeout,
};

pub(super) fn listen(local: Ipv4Addr, peer: Ipv4Addr) -> io::Result<Runtime> {
    let runtime = Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()?;
    for port in [NodePort::GossipRpc, NodePort::Gossip] {
        let listener = runtime.block_on(TcpListener::bind((local, port.port())))?;
        runtime.spawn(serve(listener, peer, port));
    }
    Ok(runtime)
}

async fn serve(listener: TcpListener, peer: Ipv4Addr, port: NodePort) {
    let limits = GossipLimits::default();
    let mut saw_other = false;
    let mut saw_rpc = false;
    loop {
        let (socket, source) = match listener.accept().await {
            Ok(pair) => pair,
            Err(error) => {
                eprintln!("gossip callback accept failed: {error}");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        if source.ip() != peer {
            // At most one diagnostic per listener. Never log unrelated IPs.
            if !saw_other {
                saw_other = true;
                eprintln!(
                    "ignored connection from unselected source on {}",
                    port.port()
                );
            }
            continue;
        }
        if port == NodePort::Gossip {
            // The second check only connects, then closes.
            eprintln!("{peer} callback on 4001");
            continue;
        }
        if !saw_rpc {
            saw_rpc = true;
            eprintln!("{peer} callback on 4002");
        }
        // #115 0x5a60018, 0x5a60136, 0x5a601ff. Charge and acquire
        // before spawning. A stalled read may occupy one of two IP slots.
        let Ok(permit) = limits.admit_connection(peer) else {
            continue;
        };
        tokio::spawn(async move {
            let _permit = permit;
            let mut stream = Stream::new(socket, peer, port.port());
            let exchange = async {
                let request = stream
                    .read_bincode::<GossipRpcRequest>(true, "gossip callback", REQUEST_LIMIT, false)
                    .await;
                if matches!(request, Ok(GossipRpcRequest::Peers)) {
                    let reply = GossipRpcResponse::Peers(Vec::new());
                    if stream.write_bincode(&reply, false, "peers").await.is_ok() {
                        eprintln!("{peer} answered Peers callback on 4002");
                    }
                }
            };
            let _ = timeout(Duration::from_secs(5), exchange).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpStream,
    };

    #[test]
    fn a_partial_callback_leaves_one_slot_and_both_permits_return() {
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let peer = Ipv4Addr::LOCALHOST;
        let listener = runtime.block_on(TcpListener::bind((peer, 0))).unwrap();
        let addr = listener.local_addr().unwrap();
        runtime.spawn(serve(listener, peer, NodePort::GossipRpc));
        let dial = || {
            let socket = TcpStream::connect(addr).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            socket
        };
        // #115 uncompressed Peers request and Peers([]) response.
        let request = [0, 0, 0, 1, 0, 1];
        let answer = |mut socket: TcpStream| {
            let mut response = [0; 7];
            socket.read_exact(&mut response).unwrap();
            assert_eq!(response, [0, 0, 0, 2, 0, 1, 0]);
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        };
        let mut first = dial();
        first.write_all(&request[..3]).unwrap();
        let mut second = dial();
        second.write_all(&request).unwrap();
        answer(second);

        // A malformed body and an oversized header both release the slot.
        // No oversized body is sent, so reading it would hang until timeout.
        for invalid in [&[0, 0, 0, 1, 0, 255][..], &[0, 0, 3, 233, 0]] {
            let mut socket = dial();
            socket.write_all(invalid).unwrap();
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        }

        let mut next = dial();
        next.write_all(&request[..2]).unwrap();
        // The listener must close a third socket before reading any bytes.
        assert_eq!(dial().read(&mut [0]).unwrap(), 0);
        next.write_all(&request[2..]).unwrap();
        answer(next);
        first.write_all(&request[3..]).unwrap();
        answer(first);

        let mut pending = [dial(), dial()];
        drop(runtime);
        for socket in &mut pending {
            match socket.read(&mut [0]) {
                Ok(0) => {}
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
                result => panic!("callback survived listener shutdown: {result:?}"),
            }
        }
    }
}

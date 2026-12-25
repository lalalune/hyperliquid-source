//! INFERRED #115 RE-012-peer-ingress. Answer only the return checks made
//! by verify_peer (0x2ae0920). No gossip relay, state, or listening by default.
//! Each listener processes at most one connection at a time. The owner drops
//! the runtime and all sockets when this peer's attempt or stream ends.

use net_utils::{GossipRpcRequest, GossipRpcResponse, tcp::asynchronous::Stream};
use node_runtime::{NodePort, gossip_rpc::REQUEST_LIMIT};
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
        runtime.spawn(async move {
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
                    continue;
                }
                if port == NodePort::Gossip {
                    // The second check only connects, then closes.
                    eprintln!("{peer} callback on 4001");
                    continue;
                }
                let mut stream = Stream::new(socket, peer, port.port());
                let exchange = async {
                    let request = stream
                        .read_bincode::<GossipRpcRequest>(
                            true,
                            "gossip callback",
                            REQUEST_LIMIT,
                            false,
                        )
                        .await;
                    if matches!(request, Ok(GossipRpcRequest::Peers)) {
                        let reply = GossipRpcResponse::Peers(Vec::new());
                        if stream.write_bincode(&reply, false, "peers").await.is_ok() {
                            eprintln!("{peer} answered Peers callback on 4002");
                        }
                    }
                };
                let _ = timeout(Duration::from_secs(5), exchange).await;
            }
        });
    }
    Ok(runtime)
}

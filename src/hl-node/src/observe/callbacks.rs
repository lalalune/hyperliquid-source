//! INFERRED #115 RE-012-peer-ingress. Answer only the return checks made
//! by verify_peer (0x2ae0920). No gossip relay, state, or listening by default.
//! One listener pair per bound command. Outbound socket lifetimes do
//! not determine how long a return check may take.

use net_utils::{GossipRpcRequest, GossipRpcResponse, tcp::asynchronous::Stream};
use node_runtime::{
    NodePort,
    gossip_rpc::{GossipLimits, REQUEST_LIMIT},
};
use std::{io, net::Ipv4Addr, time::Duration};
use tokio::{
    net::TcpListener,
    runtime::{Builder, Runtime},
    sync::watch,
    time::timeout,
};

#[derive(Default)]
pub(super) struct Listeners(Option<Bound>);

struct Bound {
    local: Ipv4Addr,
    selected: watch::Sender<Option<Ipv4Addr>>,
    _runtime: Runtime,
}

impl Listeners {
    pub(super) fn open(bind: Option<Ipv4Addr>) -> io::Result<Self> {
        let Some(local) = bind else {
            return Ok(Self::default());
        };
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let (selected, receiver) = watch::channel(None);
        for port in [NodePort::GossipRpc, NodePort::Gossip] {
            let listener = runtime.block_on(TcpListener::bind((local, port.port())))?;
            runtime.spawn(serve(listener, receiver.clone(), port));
        }
        Ok(Self(Some(Bound {
            local,
            selected,
            _runtime: runtime,
        })))
    }

    pub(super) fn local(&self) -> Option<Ipv4Addr> {
        self.0.as_ref().map(|bound| bound.local)
    }

    // Only the selected stream peer can make a return check. Continuing
    // with the same address must not interrupt a partial RPC. A change
    // invalidates earlier calls even if we later return to their address.
    pub(super) fn select(&self, peer: Ipv4Addr) {
        if let Some(bound) = &self.0 {
            bound
                .selected
                .send_if_modified(|current| current.replace(peer) != Some(peer));
        }
    }
}

async fn serve(
    listener: TcpListener,
    mut selected: watch::Receiver<Option<Ipv4Addr>>,
    port: NodePort,
) {
    // #115 0x5a5e353..0x5a5e3cc constructs the counter and permits
    // before the accept loop. Do not reset them on outbound retries.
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
        let peer = *selected.borrow_and_update();
        let Some(peer) = peer.filter(|&ip| source.ip() == ip) else {
            // At most one diagnostic per listener. Never log unrelated IPs.
            if !saw_other {
                saw_other = true;
                eprintln!(
                    "ignored connection from unselected source on {}",
                    port.port()
                );
            }
            continue;
        };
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
        let mut selection = selected.clone();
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
            tokio::select! {
                biased;
                _ = selection.changed() => {}
                _ = timeout(Duration::from_secs(5), exchange) => {}
            }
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
        let (selected, receiver) = watch::channel(Some(peer));
        runtime.spawn(serve(listener, receiver, NodePort::GossipRpc));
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

        // A completed second request proves that the first was accepted.
        // Switching away and back cannot let that earlier request resume.
        let mut stale = dial();
        stale.write_all(&request[..3]).unwrap();
        let mut second = dial();
        second.write_all(&request).unwrap();
        answer(second);
        selected.send(None).unwrap();
        selected.send(Some(peer)).unwrap();
        match stale.read(&mut [0]) {
            Ok(0) => {}
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
            result => panic!("old check survived a peer change: {result:?}"),
        }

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

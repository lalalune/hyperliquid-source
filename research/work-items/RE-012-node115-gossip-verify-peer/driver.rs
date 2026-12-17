//! Offline comparison driver. The only sockets are localhost ephemeral ports.
use net_utils::tcp::asynchronous::Stream;
use node_runtime::{NodeError, gossip_rpc::verify_peer};
use std::{
    io::{self, BufRead},
    net::Ipv4Addr,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::sleep,
};

#[path = "../../../src/node-runtime/tests/verify_peer.rs"]
mod cases;

async fn loopback(reply: &[u8], expected: bool) {
    let ip = Ipv4Addr::LOCALHOST;
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = async {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 6];
        s.read_exact(&mut request).await.unwrap();
        assert_eq!(request, [0, 0, 0, 1, 0, 1]);
        s.write_all(&(reply.len() as u32).to_be_bytes())
            .await
            .unwrap();
        s.write_u8(0).await.unwrap();
        s.write_all(reply).await.unwrap();
        let mut bytes = Vec::new();
        assert_eq!(s.read_to_end(&mut bytes).await.unwrap(), 0);
        if expected {
            let (mut second, _) = listener.accept().await.unwrap();
            assert_eq!(second.read_to_end(&mut bytes).await.unwrap(), 0);
        }
    };
    let mut ports = Vec::new();
    let client = verify_peer(
        ip,
        async |endpoint| {
            assert_eq!(*endpoint.ip(), ip);
            ports.push(endpoint.port());
            Stream::connect(addr).await
        },
        async |s, payload, wait| s.write_frame(payload, wait).await,
        async |s, timed, desc, limit| s.read_bytes(timed, desc, limit, |_| {}).await,
        sleep,
    );
    let (outcome, ()) = tokio::join!(client, server);
    assert_eq!(outcome.is_ok(), expected);
    assert_eq!(
        ports,
        if expected {
            vec![4002, 4001]
        } else {
            vec![4002]
        }
    );
    println!("loopback 000000010001 reply {reply:?} ports {ports:?} result {outcome:?}");
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--loopback") {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(30), async {
                    loopback(&[1, 0], true).await;
                    loopback(&[2, 0], true).await;
                    loopback(&[0, 1, 0], true).await;
                    loopback(&[1, 1], false).await;
                })
                .await
                .unwrap()
            });
        return;
    }
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (script, hex) = line.split_once('\t').unwrap();
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let (outcome, events, _) = cases::check(&bytes, script);
        let tag = match outcome {
            Ok(()) => 0x44,
            Err(NodeError::PeerTimeout) => 0x34,
            Err(NodeError::GossipRpc(_)) => 0x2f,
            _ => unreachable!(),
        };
        println!("{events}\t{tag:02x}");
    }
}

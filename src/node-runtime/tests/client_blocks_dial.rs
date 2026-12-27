//! INFERRED #115 RE-012-peer-ingress. The bootstrap RPC at 0x5a83698
//! reaches the same 0x5a6a640 dial loop on every missing page.
use net_utils::{FramedTcpStream, GossipRpcRequest};
use node_runtime::{NodeError, gossip_rpc::query_bootstrap_blocks_with, peer_sync::BootstrapReply};
use std::{
    io,
    net::{Ipv4Addr, TcpListener, TcpStream},
    time::{Duration, Instant},
};

#[test]
fn a_refused_dial_keeps_the_range_and_the_original_deadline() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut budgets = Vec::new();
    let start = Instant::now();
    let mut worker = None;
    let result = query_bootstrap_blocks_with(
        |left| {
            budgets.push(left);
            if budgets.len() == 1 {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            assert_eq!(budgets.len(), 2);
            let socket = TcpStream::connect_timeout(&addr, left)?;
            let (inbound, _) = listener.accept()?;
            worker = Some(std::thread::spawn(move || {
                inbound
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut stream = FramedTcpStream::new(inbound, 1000, 1000).unwrap();
                assert_eq!(
                    stream
                        .recv_limited_bincode::<GossipRpcRequest>(1000)
                        .unwrap(),
                    GossipRpcRequest::ClientBlocks {
                        start_height: 101,
                        end_height: 200
                    }
                );
                stream.send_bytes(&[0, 0, 0], None, None).unwrap();
            }));
            Ok(socket)
        },
        addr.port(),
        101,
        200,
        Duration::from_secs(300),
    );
    println!(
        "connection budgets {budgets:?}, elapsed {:?}",
        start.elapsed()
    );
    assert!(matches!(result, Ok(BootstrapReply::Blocks(ref rows)) if rows.is_empty()));
    worker.unwrap().join().unwrap();
    assert_eq!(budgets.len(), 2);
    assert!(budgets[0] <= Duration::from_secs(10));
    assert!(budgets[0] - budgets[1] >= Duration::from_secs(2));
}

#[test]
fn bootstrap_expiry_during_backoff_never_opens_a_late_connection() {
    let mut attempts = 0;
    let budget = Duration::from_millis(125);
    let start = Instant::now();
    let result = query_bootstrap_blocks_with(
        |left| {
            assert!(left <= budget);
            attempts += 1;
            Err(io::ErrorKind::ConnectionRefused.into())
        },
        4002,
        1,
        1,
        budget,
    );
    let elapsed = start.elapsed();
    println!("short bootstrap deadline {elapsed:?}, attempts {attempts}");
    assert!(matches!(result, Ok(BootstrapReply::Timeout(_))));
    assert_eq!(attempts, 1);
    assert!(elapsed >= budget && elapsed < Duration::from_secs(2));
}

#[test]
fn an_incomplete_reply_does_not_repeat_a_connected_request() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut connected = false;
    let result = query_bootstrap_blocks_with(
        |left| {
            assert!(!connected);
            connected = true;
            let socket = TcpStream::connect_timeout(&addr, left)?;
            let (mut inbound, _) = listener.accept()?;
            use std::io::Write;
            inbound.write_all(&[0, 0, 0])?;
            Ok(socket)
        },
        addr.port(),
        1,
        1,
        Duration::from_secs(10),
    );
    assert!(connected && matches!(result, Err(NodeError::GossipRpc(_))));
}

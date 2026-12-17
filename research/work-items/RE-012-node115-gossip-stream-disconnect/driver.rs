//! Offline comparison with the registered listener and the transport's real send loop.
use net_utils::{
    channel::unbounded,
    gossip::{BroadcastGroup, TcpGreeting, TcpId},
    tcp::{asynchronous::Stream, peer},
};
use node_runtime::{ConnectionRegistry, gossip_rpc::verify_peer};
use std::{
    fs,
    io::{self, BufRead, Write},
    net::Ipv4Addr,
    path::Path,
    time::{Duration, Instant},
};
use tokio::{io::duplex, time::sleep};

async fn send<const EXPLICIT: bool>(
    ip: Ipv4Addr,
    first: &mut (dyn FnMut() + Send),
) -> (u64, String) {
    let (local, _remote) = duplex(64);
    let stream = Stream::new(local, ip, 4001);
    let (_tx, rx) = unbounded();
    let mut ticks = 0;
    let out = peer::run::<EXPLICIT>(
        stream,
        rx,
        3,
        async || {
            ticks += 1;
            verify_peer(
                ip,
                async |addr| {
                    if ticks == 3 && addr.port() == 4001 {
                        Err("offline")
                    } else {
                        Ok(())
                    }
                },
                async |_, _, _| Ok(()),
                async |_, _, _, _| Ok(vec![1, 0]),
                sleep,
            )
            .await?;
            Ok(())
        },
        first,
    )
    .await;
    assert_eq!(ticks, 3);
    assert_eq!(out.successful_checks, 2);
    assert_eq!(
        out.reason,
        "peer verification failed: Timed out connecting to peer"
    );
    (out.successful_checks, out.reason)
}

#[tokio::main(flavor = "current_thread", start_paused = true)]
async fn main() {
    let home = std::env::args().nth(1).unwrap();
    let mut reg = ConnectionRegistry::for_gossip(true);
    let rpc = reg.gossip_rpc();
    let init = "2024-02-29T14:00:00".parse().unwrap();
    let log = reg.gossip_connection_log(&home, || init, || 115);
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split('\t');
        let ip: Ipv4Addr = fields.next().unwrap().parse().unwrap();
        let flags: u8 = fields.next().unwrap().parse().unwrap();
        let started = fields.next().unwrap().parse().unwrap();
        let now = fields.next().unwrap().parse().unwrap();
        let n: u64 = fields.next().unwrap().parse().unwrap();
        let bytes = fields.next().unwrap();
        let reason = String::from_utf8(
            (0..bytes.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&bytes[i..i + 2], 16).unwrap())
                .collect(),
        )
        .unwrap();
        let greeting = TcpGreeting {
            send_abci: flags & 1 != 0,
            broadcast_group: if flags & 2 == 0 {
                BroadcastGroup::Default
            } else {
                BroadcastGroup::SplitClientBlocks
            },
            id: TcpId::Live,
        };
        log.record_greeting(ip, &greeting, || now);
        if flags & 4 != 0 {
            continue;
        }
        let at = Instant::now();
        for _ in 0..1 + (flags >> 4 & 1) {
            reg.admit_connection(ip, true, true, Duration::ZERO, at)
                .unwrap();
        }
        let mut first = true;
        let clock = || {
            if std::mem::take(&mut first) {
                started
            } else {
                now
            }
        };
        let result = log
            .run_stream(ip, clock, async |notify| {
                if flags & 8 != 0 {
                    if flags & 2 == 0 {
                        send::<true>(ip, notify).await
                    } else {
                        send::<false>(ip, notify).await
                    }
                } else {
                    if n != 0 {
                        notify();
                    }
                    (n, reason.clone())
                }
            })
            .await;
        assert_eq!(result, (n, reason));
        let row = *rpc.child_peers().get(ip).unwrap();
        assert_eq!(row.verified, n > 0);
        assert!(reg.disconnect_stream(ip, at));
        if flags & 16 != 0 {
            let row = *rpc.child_peers().get(ip).unwrap();
            assert_eq!(row.connection_count, 1);
            assert_eq!(row.verified, n > 0);
            assert!(reg.disconnect(ip));
        }
        assert!(rpc.child_peers().get(ip).is_none());
    }
    drop(log);
    let path = Path::new(&home).join("data/node_logs/gossip_connections/hourly/20240229/14");
    io::stdout().write_all(&fs::read(path).unwrap()).unwrap();
}

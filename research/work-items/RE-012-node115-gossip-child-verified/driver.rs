//! Exercise the registered listener and observe the same RPC object throughout each case.
use chrono::NaiveDateTime;
use node_runtime::{
    Chain, ConnectionRegistry, ConnectionRejectReason, GossipConfigInner,
    net_utils::GossipRpcRequest,
};
use std::{
    fs,
    future::{poll_fn, ready},
    io::{self, BufRead, Write},
    net::Ipv4Addr,
    path::Path,
    pin::pin,
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

fn main() {
    let home = std::env::args().nth(1).unwrap();
    let mut out = io::stdout().lock();
    let mut config =
        GossipConfigInner::default_for_chain(Chain::Local, vec![Ipv4Addr::LOCALHOST]).unwrap();
    config.n_gossip_peers = Some(100);
    for row in io::stdin().lock().lines() {
        let row = row.unwrap();
        let mut parts = row.split_ascii_whitespace();
        let op = parts.next().unwrap();
        let ip: Ipv4Addr = parts.next().unwrap().parse().unwrap();
        let stamp: NaiveDateTime = parts.next().unwrap().parse().unwrap();
        let mut state = ConnectionRegistry::for_gossip(true);
        state.set_gossip_config(&config);
        let rpc = state.gossip_rpc();
        let log = state.gossip_connection_log(&home, || stamp, || 115);
        let mut ticks = log.checks(ip);
        let now = Instant::now();
        for item in parts.rev() {
            let (addr, count) = item.split_once(',').unwrap();
            for _ in 0..count.parse::<u8>().unwrap() {
                state
                    .admit_connection(addr.parse().unwrap(), true, true, Duration::ZERO, now)
                    .unwrap();
            }
        }
        let mut clocks = 0;
        let clock = || {
            clocks += 1;
            stamp
        };
        let status = match op {
            "claim" => match state.admit_connection(ip, true, true, Duration::ZERO, now) {
                Ok(()) => 1,
                Err(ConnectionRejectReason::PeerAlreadyConnected) => 0,
                Err(e) => panic!("{e}"),
            },
            "release" => u8::from(state.disconnect(ip)),
            "first" | "repeat" | "pending" | "error" => {
                let limit = if op == "repeat" { 2 } else { 1 };
                let mut polls = 0;
                let mut task = pin!(ticks.run(
                    |wait| {
                        assert_eq!(wait, Duration::from_secs(10));
                        ready(())
                    },
                    |key| {
                        assert_eq!(key, ip);
                        polls += 1;
                        let result = match op {
                            "error" => Poll::Ready(Err(2u8)),
                            "pending" => Poll::Pending,
                            _ if polls > limit => Poll::Pending,
                            _ => Poll::Ready(Ok(())),
                        };
                        poll_fn(move |_| result)
                    },
                    clock,
                ));
                match task.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
                    Poll::Ready(error) => error,
                    Poll::Pending => u8::from(op == "pending"),
                }
            }
            _ => panic!("bad operation"),
        };
        assert_eq!(clocks, u8::from(ticks.successes() > 0));
        let body = rpc
            .respond(Ipv4Addr::LOCALHOST, &GossipRpcRequest::Peers)
            .unwrap();
        out.write_all(&[status, clocks, state.is_connected(ip) as u8])
            .unwrap();
        out.write_all(&ticks.successes().to_le_bytes()).unwrap();
        out.write_all(&(state.len() as u64).to_le_bytes()).unwrap();
        out.write_all(&(body.len() as u32).to_le_bytes()).unwrap();
        out.write_all(&body).unwrap();
    }
    let path = Path::new(&home).join("data/node_logs/gossip_connections/hourly/20240229/14");
    out.write_all(&fs::read(path).unwrap()).unwrap();
}

//! Publish a sequence of child snapshots in an isolated home and return the Peers bodies.
use chrono::NaiveDateTime;
use node_runtime::{
    gossip_rpc::GossipRpc,
    net_utils::{GossipRpcRequest, PeerEntry},
};
use std::{
    fs,
    io::{self, BufRead, Write},
    net::Ipv4Addr,
    path::Path,
};

fn main() {
    let home = std::env::args().nth(1).unwrap();
    let rpc = GossipRpc::default();
    let start = "2016-12-31T23:00:00".parse::<NaiveDateTime>().unwrap();
    let mut log = rpc.child_peer_report(&home, || start, || 115);
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut row = line.split_ascii_whitespace();
        let stamp = row.next().unwrap().parse::<NaiveDateTime>().unwrap();
        rpc.replace_peers(row.rev().map(|item| {
            let mut fields = item.split(',');
            PeerEntry {
                ip: fields.next().unwrap().parse().unwrap(),
                is_validator: fields.next().unwrap() == "1",
                value: fields.next().unwrap().parse().unwrap(),
            }
        }));
        let bytes = rpc
            .respond(Ipv4Addr::LOCALHOST, &GossipRpcRequest::Peers)
            .unwrap();
        let mut sampled = false;
        let changed = log.record_if_changed(|| {
            assert!(!sampled);
            sampled = true;
            stamp
        });
        assert_eq!(changed, sampled);
        assert_eq!(log.last_report(), Some(&rpc.child_peers()));
        out.write_all(&[changed as u8]).unwrap();
        out.write_all(&(bytes.len() as u32).to_le_bytes()).unwrap();
        out.write_all(&bytes).unwrap();
    }
    drop(log);
    let path = Path::new(&home).join("data/node_logs/gossip_rpc/hourly/20161231/23");
    out.write_all(&fs::read(path).unwrap()).unwrap();
}

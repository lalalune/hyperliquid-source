use info_api::{global_constants::ChainName, handler::*, response::vault_summaries::*};
use std::io::{self, BufRead};
fn main() {
    let mut input = io::stdin().lock().lines().map(Result::unwrap);
    let mut s = InfoStateSnapshot::new(ChainName::Mainnet, 1, u64::MAX);
    let rows = (0..6)
        .map(|i| {
            let row = input.next().unwrap();
            let (hex, time) = row.split_once(' ').unwrap();
            VaultSummary {
                name: format!("v{i}"),
                vault_address: [160 + i; 20],
                leader: std::array::from_fn(|n| {
                    u8::from_str_radix(&hex[n * 2..n * 2 + 2], 16).unwrap()
                }),
                tvl: i as f64 * 1.25 - 2.,
                is_closed: i % 2 == 1,
                relationship: VaultRelationship::Normal,
                create_time_millis: time.parse().unwrap(),
            }
        })
        .collect();
    s.vault_cache.refresh(6, || rows);
    let mut server = InfoApiServer::new(s);
    for line in input {
        let (now, body) = line.split_once(' ').unwrap();
        server.snapshot.vault_now_ms = now.parse().unwrap();
        let r = server.handle_post([127, 0, 0, 1].into(), body.as_bytes(), 0.);
        assert_eq!(server.active_snapshot_readers(), 0);
        println!("{} {}", r.status, r.body);
    }
}

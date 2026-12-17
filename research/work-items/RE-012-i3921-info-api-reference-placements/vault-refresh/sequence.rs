use info_api::{global_constants::ChainName, handler::*, response::vault_summaries::*};
use std::io::{self, BufRead};
fn main() {
    let mut server = InfoApiServer::new(InfoStateSnapshot::new(ChainName::Mainnet, 1, 0));
    let mut rows = Vec::new();
    for line in io::stdin().lock().lines().map(Result::unwrap) {
        let mut f = line.split_whitespace();
        match f.next().unwrap() {
            "row" => {
                let i = rows.len() as u8;
                rows.push(VaultSnapshot {
                    name: format!("v{i}"),
                    vault_address: [160 + i; 20],
                    leader: [1 + i % 2; 20],
                    is_closed: i % 2 == 1,
                    relationship: VaultRelationship::Normal,
                    equity: f.next().unwrap().parse().unwrap(),
                    create_time_millis: f.next().unwrap().parse().unwrap(),
                });
            }
            "request" => {
                server.snapshot.vaults = Some(
                    f.next()
                        .unwrap()
                        .bytes()
                        .filter(|b| *b != b'-')
                        .map(|b| rows[(b - b'0') as usize].clone())
                        .collect(),
                );
                server.snapshot.vault_now_ms = f.next().unwrap().parse().unwrap();
                let response =
                    server.handle_post([127, 0, 0, 1].into(), f.next().unwrap().as_bytes(), 0.);
                assert_eq!(response.status, 200);
                assert_eq!(server.active_snapshot_readers(), 0);
                let bits = server
                    .snapshot
                    .vault_cache
                    .summaries()
                    .iter()
                    .map(|r| format!("{:016x}", r.tvl.to_bits()))
                    .collect::<Vec<_>>();
                println!("{}|{}", bits.join(","), response.body);
            }
            _ => unreachable!(),
        }
    }
}

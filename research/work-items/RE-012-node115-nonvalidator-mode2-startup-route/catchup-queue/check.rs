use hl_node::{
    cli::CheckpointHandoff,
    node_runtime::{Chain, GossipConfigInner},
};
use std::net::Ipv4Addr;
fn main() {
    let mut count = 0;
    for line in include_str!("trace.log")
        .lines()
        .filter_map(|s| s.strip_prefix("case "))
    {
        let (input, expected) = line.split_once(" = ").unwrap();
        let mut nums = input.split_whitespace();
        let n: usize = nums.next().unwrap().parse().unwrap();
        let roots = [4, 9, 7, 4, 5, 6, 8, 10][..n]
            .iter()
            .map(|&x| Ipv4Addr::new(192, 0, 2, x))
            .collect();
        let config = GossipConfigInner::default_for_chain(Chain::Testnet, roots).unwrap();
        for child in [
            CheckpointHandoff::Missing(config.clone()),
            CheckpointHandoff::Stale(config),
        ] {
            let mut queue = child.catch_up_peers().unwrap();
            let mut words = nums.clone();
            let mut used = 0;
            for pair in expected.split_whitespace() {
                let (ip, chain) = queue
                    .select_peer(|| {
                        used += 1;
                        words.next().unwrap().parse().unwrap()
                    })
                    .unwrap();
                assert_eq!(chain, Chain::Testnet);
                assert_eq!(format!("{}:{used}", u32::from_le_bytes(ip.octets())), pair);
                count += 1;
            }
            assert_eq!(words.next(), None);
        }
    }
    assert_eq!(count, 792);
    println!("{count} projected selections matched");
}

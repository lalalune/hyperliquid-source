//! Rows of research/work-items/RE-012-node115-server-is-node-ip/vectors.tsv:
//! the #115 closure 0x4fc4e60 interpreted over flat and tree tables, both
//! timing paths and the lock variants. Each row's live entries, in table
//! order, and its query must give the emulated AL.

use std::net::Ipv4Addr;

use super::{server_is_node_ip, NodeIpEntry};

const VECTORS: &str =
    include_str!("../../../../../research/work-items/RE-012-node115-server-is-node-ip/vectors.tsv");

fn table(field: &str) -> Vec<NodeIpEntry> {
    if field == "-" {
        return Vec::new();
    }
    field
        .split(',')
        .map(|item| {
            let (key, ip) = item.split_once(':').expect("key:ip");
            let mut bytes = [0u8; 20];
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&key[2 * index..2 * index + 2], 16).expect("hex key");
            }
            (bytes, ip.parse().expect("IPv4 value"))
        })
        .collect()
}

#[test]
fn lookups_match_the_emulated_closure() {
    let mut lines = VECTORS.lines();
    let header: Vec<&str> = lines.next().expect("header").split('\t').collect();
    let column = |name: &str| header.iter().position(|h| *h == name).expect(name);
    let (live, query, al) = (column("live"), column("query"), column("al"));
    let mut seen = [0usize; 2];
    for line in lines {
        let row: Vec<&str> = line.split('\t').collect();
        let peer: Ipv4Addr = row[query].parse().expect("query");
        let expected = match row[al] {
            "0" => false,
            "1" => true,
            other => panic!("AL {other}"),
        };
        assert_eq!(
            server_is_node_ip(&table(row[live]), peer),
            expected,
            "{}",
            row[0]
        );
        seen[usize::from(expected)] += 1;
    }
    assert_eq!(seen, [19, 21]);
}

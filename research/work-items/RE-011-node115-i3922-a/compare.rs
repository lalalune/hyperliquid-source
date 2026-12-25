mod filter;
use evm_rpc::handlers::{LogAdmission, RpcLog};
use std::io::{self, BufRead};

fn log(a: u8, topics: &[u8]) -> RpcLog {
    RpcLog {
        address: [0xa0 + a; 20],
        topics: topics.iter().map(|t| [0x70 + t; 32]).collect(),
        data: vec![],
        block_number: 100,
        block_hash: [0; 32],
        block_timestamp: None,
        tx_hash: None,
        tx_index: 99,
        log_index: 99,
        removed: false,
    }
}

fn ids(s: &str) -> impl Iterator<Item = u8> + '_ {
    s.split_terminator(',').map(|v| v.parse().unwrap())
}

fn main() {
    let rows = vec![
        vec![log(2, &[4, 3, 2, 1])],
        vec![log(1, &[1, 2, 3, 4]), log(3, &[1, 2, 3])],
    ];
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let fields: Vec<_> = line.split('\t').collect();
        let mut header = [0u8; 256];
        for bit in fields[1].split_terminator(',') {
            let bit: usize = bit.parse().unwrap();
            header[255 - bit / 8] |= 1 << (bit % 8);
        }
        let query = LogAdmission {
            addresses: ids(fields[2]).map(|a| [0xa0 + a; 20]).collect(),
            topics: std::array::from_fn(|i| ids(fields[i + 3]).map(|t| [0x70 + t; 32]).collect()),
            from_block: 100,
            to_block: 100,
            range_charge: None,
            needs_permit: false,
        };
        let mut visits = 0;
        let hits = filter::Filter::new(&query).select(&header, || {
            visits += 1;
            &rows
        });
        let pairs = hits
            .iter()
            .map(|(tx, i, _)| format!("{tx}/{i}"))
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "{} {} {}",
            fields[0],
            visits,
            if pairs.is_empty() { "-" } else { &pairs }
        );
    }
}

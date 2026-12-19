//! Replays the node #115 interpretations of the block builders' receipt-row slice
//! (research/work-items/RE-011-i3918-builder-receipt-row/cases.tsv, three builders) against
//! `evm::block_receipts`.
use evm::block_log_scan::ExecutionStatus;
use evm::block_receipts::{BlockReceipts, ResultGas};

const CASES: &str =
    include_str!("../../../research/work-items/RE-011-i3918-builder-receipt-row/cases.tsv");

fn replay(txs: &str) -> (Vec<String>, Vec<String>, u64) {
    let (list, cum0) = txs.rsplit_once('|').unwrap();
    let mut block = BlockReceipts::<usize>::starting_at(cum0.parse().unwrap());
    let mut per_address = Vec::new();
    for tx in list.split(';') {
        let f: Vec<&str> = tx.split(':').collect();
        let status = match f[0] {
            "success" => ExecutionStatus::Success,
            "revert" => ExecutionStatus::Revert,
            "halt" => ExecutionStatus::Halt,
            other => panic!("kind {other}"),
        };
        let tx_type: u8 = f[1].parse().unwrap();
        let byte = u8::from_str_radix(f[2], 16).unwrap();
        let g: Vec<u64> = f[3].split('.').map(|v| v.parse().unwrap()).collect();
        let gas = ResultGas {
            spent: g[0],
            state_spent: g[1],
            refunded: g[2],
            floor: g[3],
        };
        let logs: Vec<usize> = (0..f[4].parse().unwrap()).collect();
        let total = block.push_result(tx_type, [byte; 20], status, gas, logs);
        per_address.push(format!("{byte:02x}={total}"));
    }
    let rows = block
        .rows
        .iter()
        .map(|r| {
            format!(
                "{}/{}/{}/{}",
                r.tx_type,
                u8::from(r.success),
                r.cumulative_gas_used,
                r.logs.len()
            )
        })
        .collect();
    (rows, per_address, block.cumulative_gas_used)
}

#[test]
fn every_interpreted_block_matches() {
    let mut lines = CASES.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    assert_eq!(
        header,
        [
            "builder",
            "case",
            "receipts",
            "per_address",
            "cum",
            "logs_equal",
            "drops",
            "frees",
            "grown",
            "txs"
        ]
    );
    let mut n = 0;
    for line in lines {
        let c: Vec<&str> = line.split('\t').collect();
        let (rows, per_address, cum) = replay(c[9]);
        assert_eq!(rows.join(" "), c[2], "{} {} receipts", c[0], c[1]);
        assert_eq!(per_address.join(" "), c[3], "{} {} per-address", c[0], c[1]);
        assert_eq!(cum.to_string(), c[4], "{} {} cumulative", c[0], c[1]);
        // The interpreter compared every row's logs with the logs of its result.
        assert_eq!(c[5], "1", "{} {} logs", c[0], c[1]);
        n += 1;
    }
    assert_eq!(n, 54);
}

#[test]
fn gas_used_edges() {
    let g = |spent, refunded, floor| {
        ResultGas {
            spent,
            state_spent: 9,
            refunded,
            floor,
        }
        .used()
    };
    assert_eq!(g(50_000, 10_000, 0), 40_000);
    assert_eq!(g(30_000, 9_000, 25_000), 25_000);
    assert_eq!(g(1_000, 5_000, 0), 0);
    assert_eq!(g(1_000, 5_000, 21_000), 21_000);
    assert_eq!(g(u64::MAX, 0, 0), u64::MAX);
}

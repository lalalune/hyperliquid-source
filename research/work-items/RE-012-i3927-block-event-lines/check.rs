//! Run the real startup settings parser against the existing constructor matrix.
use node::diag::cases;
use startup::OutputSettings;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[no_mangle]
pub fn opaque(_: *const u8) {
    panic!("unexpected sampling path")
}

#[test]
fn check_lines() {
    cases::lines();
}
#[test]
fn fill_conditions() {
    cases::fills();
}
#[test]
fn unsupported_variants() {
    cases::errors();
}

#[test]
fn selection() {
    let flags = [
        "write-trades",
        "write-fills",
        "write-raw-book-diffs",
        "write-order-statuses",
        "write-misc-events",
        "write-hip3-oracle-updates",
        "write-system-and-core-writer-actions",
        "disable-output-file-buffering",
        "batch-by-block",
        "stream-with-block-info",
        "serve-evm-rpc",
        "serve-info",
    ];
    let mut seen = [false; 512];
    for row in include_str!("writers.tsv").lines().skip(1) {
        let cols = row.split('\t').collect::<Vec<_>>();
        let bits: usize = cols[0].parse().unwrap();
        let i = ((bits >> 1) & 127) | ((bits >> 2) & 384);
        assert!(!seen[i]);
        seen[i] = true;
        let r = OutputSettings::read(
            |flag| bits & (1 << (flags.iter().position(|&f| f == flag).unwrap() + 1)) != 0,
            |k| match k {
                "replica-cmds-style" => Some(b"actions"),
                "write-user-clearinghouse-states" => None,
                _ => panic!(),
            },
        )
        .unwrap();
        assert_eq!(r.conflicting_stream_flags(), cols[2] == "conflict");
        if r.conflicting_stream_flags() {
            continue;
        }
        let suffix = if r.batch_by_block {
            "_by_block"
        } else if r.stream_with_block_info {
            "_streaming"
        } else {
            ""
        };
        let mut names = vec![];
        for n in r.enabled_writer_names() {
            names.push(format!("{n}{suffix}"));
            if n == "node_fills" {
                names.push(format!("node_twap_statuses{suffix}"));
            }
        }
        let expected = cols[1]
            .split(',')
            .take_while(|&v| v != "evm_block_and_receipts")
            .collect::<Vec<_>>();
        assert_eq!(names, expected, "{row}");
    }
    assert!(seen.into_iter().all(|x| x));
}

#[test]
fn hour_and_day_boundaries() {
    cases::rollover();
}

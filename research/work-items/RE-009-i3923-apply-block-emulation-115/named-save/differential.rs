use node115_abci::apply_block_115::*;
fn ring(n: u64) -> HistoryMapRepr {
    HistoryMapRepr::VecDeque {
        cap: n,
        head: n / 2,
        entries: (0..n).map(|i| (i, [7; 32])).collect(),
    }
}

fn engine(
    height: u64,
    freeze: Option<u64>,
    mode: EngineWatermarkMode,
    n: u64,
) -> ApplyBlockEngine115 {
    ApplyBlockEngine115 {
        raw_hash_mode: mode,
        digest_watermark: None,
        state_height: height,
        state_round: 0,
        state_parent_time: (0, 0),
        freeze_height: freeze,
        feature_tag: 3,
        replay_counter: 0,
        tls_block_depth: 0,
        raw_history: ring(n),
        digest_history: ring(n),
    }
}

const EXPECTED: &[u8] =
    include_bytes!("../../RE-009-node115-abci-closure/named-checkpoint/index-values.rmp");

fn main() {
    let mut successes = 0;
    for h in [0, 1, 10000, 1 << 32, 1 << 63, u64::MAX] {
        let e = engine(h, None, EngineWatermarkMode::None, 0);
        for fail in 0..=75 {
            let step = std::cell::Cell::new(0);
            let mut ptr = std::ptr::null();
            let mut index = 0;
            let tail = std::array::from_fn(|i| i as u8 ^ h as u8);
            let result = e.write_named_snapshot(
                "periodic/42",
                |height| {
                    assert_eq!(height, h);
                    step.set(1);
                    tail
                },
                |_, buf| {
                    assert_eq!(step.get(), 1);
                    buf.push(index);
                    index += 1;
                    if index - 1 == fail { Err(fail) } else { Ok(()) }
                },
                |bytes, path| {
                    assert_eq!(path, "periodic/42");
                    assert_eq!(bytes, EXPECTED);
                    ptr = bytes.as_ptr();
                    step.set(2);
                    if fail == 74 { Err(74) } else { Ok(()) }
                },
            );
            assert_eq!(index, (fail + 1).min(74));
            assert_eq!(step.get(), if fail < 74 { 1 } else { 2 });
            if fail < 75 {
                assert_eq!(result.unwrap_err(), fail);
            } else {
                let (bytes, saved) = result.unwrap();
                assert_eq!(bytes.as_ptr(), ptr);
                assert_eq!(bytes, EXPECTED);
                assert_eq!(saved.height, h);
                assert_eq!(saved.auxiliary, tail);
                successes += 1;
            }
        }
    }
    println!(
        "named fixture bytes={} successes={successes} child_failures=444 sink_failures=6",
        EXPECTED.len()
    );
}

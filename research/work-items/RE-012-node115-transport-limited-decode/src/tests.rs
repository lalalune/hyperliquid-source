use super::*;

fn shared(wire: &[u8], limit: usize) -> Result<TcpGreeting, DecodeError> {
    let config = bincode_fork::standard().with_limit_bytes(limit as u64);
    bincode_fork::decode_from_slice(wire, config).map(|(value, _)| value)
}

/// Direct, blocking outside a runtime and blocking with a worker handoff.
fn check(wire: &[u8], limit: usize, blocking: bool) {
    assert_eq!(
        limited_decode::<TcpGreeting>(wire, limit, blocking, "greeting"),
        shared(wire, limit),
        "{wire:?} limit {limit} blocking {blocking}"
    );
}

fn cases(blocking: bool) {
    for flag in [0, 1, 2] {
        for tag in 0..=u8::MAX {
            for tail in 0..=5 {
                let wire = [&[flag, tag][..], &vec![0; tail]].concat();
                for limit in [0, 4, 5, 8, 9, 1_000] {
                    check(&wire, limit, blocking);
                }
            }
        }
    }
    check(&[], 1_000, blocking);
}

#[test]
fn direct_matches_the_shared_codec() {
    cases(false);
}

#[test]
fn blocking_outside_a_runtime_matches() {
    cases(true);
}

#[test]
fn blocking_on_a_worker_matches() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async { tokio::spawn(async { cases(true) }).await.unwrap() });
}

/// 0x2451fc0 returns the 65-byte diagnostic that 0x27002e2 panics with.
#[test]
#[should_panic(expected = "can call blocking only when running on the multi-threaded runtime")]
fn blocking_on_a_current_thread_runtime_panics() {
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    runtime.block_on(async { check(&[1, 0, 0], 1_000, true) });
}

/// The direct path at 0x2700118 accepts trailing input.
#[test]
fn trailing_bytes_are_accepted() {
    let value = limited_decode::<TcpGreeting>(&[1, 1, 0, 9, 9], 9, false, "").unwrap();
    assert!(value.send_abci);
    assert_eq!(value.broadcast_group, BroadcastGroup::SplitClientBlocks);
}

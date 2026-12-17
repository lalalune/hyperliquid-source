use super::*;
use bincode_fork::{Decode, DecoderImpl as Fork, SliceReader as ForkReader, standard};
use evm::EvmKvsMsg;
use net_utils::stream_protocols::EvmKvsMsg as Reference;

fn check(wire: &[u8], limit: usize, blocking: bool) {
    let config = standard().with_limit_bytes(limit as u64);
    let expected = Reference::decode(&mut Fork::new(ForkReader::new(wire), config)).map(|m| match m {
        Reference::Done => EvmKvsMsg::Done,
        Reference::Batch(rows) => EvmKvsMsg::Batch(
            rows.into_iter().map(|(k, v)| (k.0.into(), v.0.into())).collect(),
        ),
    });
    let found = limited_decode::<EvmKvsMsg>(wire, limit, blocking, "evm kvs");
    assert_eq!(found, expected, "{wire:?} limit {limit} blocking {blocking}");
}

fn cases(blocking: bool) {
    let mut long = vec![0, 2, 251, 44, 1];
    long.extend([7; 300]);
    long.extend([0, 1, 9, 2, 8, 8, 99]);
    let wires = [
        long,
        vec![],
        vec![0],
        vec![0, 0],
        vec![0, 1, 3, 1, 2, 3, 2, 4, 5, 77],
        vec![0, 3, 1, 1, 1, 2, 0, 0, 1, 3, 1, 4],
        vec![0, 253, 0, 0, 0, 0, 0, 0, 0, 1],
        vec![0, 253, 255, 255, 255, 255, 255, 255, 255, 255],
        vec![1],
        vec![1, 5],
        vec![2],
        vec![251, 1, 0],
        vec![252, 0, 0, 1, 0],
        vec![253],
        vec![255],
    ];
    for wire in &wires {
        for end in 0..=wire.len() {
            for limit in [0, 3, 4, 11, 12, 43, 44, 60, 75, 76, 107, 108, 400, 4_000] {
                check(&wire[..end], limit, blocking);
            }
        }
    }
}

#[test]
fn direct_matches_net_utils() {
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

/// 0x232c181 charges 32 bytes per row. 0x26ff944 stores the Done niche.
#[test]
fn layout() {
    assert_eq!(size_of::<evm::Row>(), 32);
    assert_eq!(size_of::<EvmKvsMsg>(), 24);
    assert_eq!(size_of::<Result<EvmKvsMsg, DecodeError>>(), 32);
}

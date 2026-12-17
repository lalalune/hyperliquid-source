use super::*;
use bincode_fork::de::{BlockWire, GossipResponse as Wire};
use bincode_fork::{DecoderImpl as Fork, SliceReader as ForkReader, standard};
use response::{GossipResponse, node_date};

/// The fork decoder is the reference for values and errors.
fn expected(wire: &[u8], limit: usize) -> Result<Wire, DecodeError> {
    let config = standard().with_limit_bytes(limit as u64);
    Wire::decode_with_calendar(&mut Fork::new(ForkReader::new(wire), config), node_date)
}

fn check(wire: &[u8], limit: usize, blocking: bool) {
    let found = limited_decode::<GossipResponse>(wire, limit, blocking, "response");
    match (found, expected(wire, limit)) {
        (Err(a), Err(b)) => assert_eq!(a, b, "{wire:?} limit {limit}"),
        (Ok(GossipResponse::Peers(a)), Ok(Wire::Addresses(b))) => assert_eq!(a, b),
        (Ok(GossipResponse::Status(a)), Ok(Wire::Status(b))) => {
            let a = a.map(|s| {
                let h = s.hardfork;
                ([s.hardfork_height, s.latest_height, h.version, h.round], s.latest_consensus_round)
            });
            assert_eq!(a, b.map(|s| (s.fields, s.round)));
        }
        (Ok(GossipResponse::ClientBlocks(Ok(a))), Ok(Wire::ClientBlocks(Ok(b)))) => {
            let rows: Vec<(&BlockWire, _)> = a.iter().map(|(x, y)| (&**x, &**y)).collect();
            assert_eq!(rows, b.iter().map(|r| (&r.block, &r.attachments)).collect::<Vec<_>>());
        }
        (Ok(GossipResponse::ClientBlocks(Err(a))), Ok(Wire::ClientBlocks(Err(_)))) => {
            // The wire index selects the named error. Its fields follow in order.
            let text = format!("{a:?}");
            let names = [
                "PeerOnlyRequest", "InvalidRange { start_round: 6, end_round: 7 }", "RangeTooLarge",
                "RateLimited", "NoClientBlocks",
                "RoundTooSmall { start_round: 6, first_parent_round: 7 }",
                "RoundTooLarge { end_round: 6, max_round: 7 }",
            ];
            assert_eq!(text, names[wire[2] as usize]);
        }
        (a, b) => panic!("{wire:?} limit {limit}: {a:?} against {b:?}"),
    }
}

fn cases(blocking: bool) {
    let mut client = vec![0, 0, 1];
    client.extend([0; 73]);
    let mut many = vec![1, 65];
    for i in 0..65 {
        many.extend([0, 0, 0, 0, i, i & 1, i]);
    }
    let mut wires = vec![
        client,
        many,
        vec![],
        vec![1, 0],
        vec![1, 3, 0, 1, 2, 3, 4, 0, 1, 0, 0, 0, 0, 1, 1, 2, 0, 1, 2, 3, 4, 1, 3, 99],
        vec![1, 1, 0, 1, 2, 3, 4, 2],
        vec![2, 0, 9],
        vec![2, 1, 1, 2, 3, 4, 0],
        vec![2, 1, 1, 2, 3, 4, 1, 5, 88],
        vec![2, 2],
        vec![3],
        vec![0, 2],
    ];
    wires.extend((0..=7).map(|tag| vec![0, 1, tag, 6, 7]));
    for wire in &wires {
        for end in 0..=wire.len() {
            for limit in [0, 12, 45, 46, 83, 84, 213, 214, 10_000] {
                check(&wire[..end], limit, blocking);
            }
        }
    }
}

#[test]
fn direct_matches_the_fork() {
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

#[test]
fn sixty_five_peers_use_the_tree() {
    use bincode_fork::peers::PeerSet;
    for (n, tree) in [(64, false), (65, true)] {
        let mut wire = vec![1, n];
        for i in 0..n {
            wire.extend([0, 0, 0, 0, i, 0, i]);
        }
        let Ok(GossipResponse::Peers(set)) = limited_decode(&wire, 10_000, false, "") else {
            panic!()
        };
        assert_eq!(matches!(set, PeerSet::Tree(_)), tree);
    }
}

/// 0x26ff326 compares the first word with 5, and 0x26ff4d1 copies 48 bytes.
#[test]
fn result_is_three_xmm_words() {
    assert_eq!(size_of::<GossipResponse>(), 48);
    assert_eq!(size_of::<Result<GossipResponse, DecodeError>>(), 48);
}

//! RE-012-node115-gossip-rpc-dispatch. Fixed wire observations and offline controls.
use net_utils::{ClientBlocksError, GossipRpcRequest, GossipStatus, PeerEntry, TcpListener};
use node_runtime::gossip_rpc::wire::{
    Attachment, Client, Parent, QuorumCertificate, TimeoutCertificate,
};
use node_runtime::gossip_rpc::{GossipRpc, decode_client_blocks, query_client_blocks};
use node_runtime::{GossipConfigInner, PeerTable};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const LIMIT: u64 = 10_000_000;

fn request(start_height: u64, end_height: u64) -> GossipRpcRequest {
    GossipRpcRequest::ClientBlocks {
        start_height,
        end_height,
    }
}

// 00 00 01, 9 signature scalars, 20 author bytes, zero hashes, timestamp,
// QC tag, five scalars, 32 hash bytes, no votes, no proof, no attachments.
fn fixture(round: u8) -> [u8; 76] {
    let mut bytes = [0; 76];
    bytes[2] = 1;
    bytes[38] = round;
    bytes
}

fn row(round: u8) -> Client {
    decode_client_blocks(&fixture(round), LIMIT)
        .unwrap()
        .unwrap()
        .pop()
        .unwrap()
}

fn qc(round: u64) -> QuorumCertificate {
    QuorumCertificate {
        fields: [0, 0, round, 0, 0],
        hash: [0; 32],
        votes: vec![],
    }
}

#[test]
fn clients_are_typed_and_both_discriminants_are_metered() {
    let mut rpc = GossipRpc::default();
    let bytes = fixture(17);
    rpc.retain_client(row(17));
    assert_eq!(rpc.cached_rounds(), Some((17, 18)));
    assert_eq!(rpc.respond(LOCAL, &request(18, 18)).unwrap(), bytes);
    for end in 0..bytes.len() {
        assert!(decode_client_blocks(&bytes[..end], LIMIT).is_err(), "{end}");
    }
    for (index, value) in [(0, 2), (1, 2), (35, 2), (74, 2), (75, 1)] {
        let mut corrupt = bytes;
        corrupt[index] = value;
        assert!(decode_client_blocks(&corrupt, LIMIT).is_err(), "{index}");
    }
    assert!(decode_client_blocks(&[0, 0, 1, 1, 42], LIMIT).is_err());
    assert!(decode_client_blocks(&[0, 1, 7], LIMIT).is_err());
    assert!(decode_client_blocks(&[0, 0, 0], 15).is_err());
    assert_eq!(decode_client_blocks(&[0, 0, 0], 16).unwrap(), Ok(vec![]));
    assert_eq!(
        decode_client_blocks(&[0, 0, 0, 99], 16).unwrap(),
        Ok(vec![])
    );
}

#[test]
fn admission_precedes_span_then_cache_and_bounds() {
    let mut rpc = GossipRpc::default();
    assert_eq!(rpc.respond(REMOTE, &request(7, 4)).unwrap(), [0, 1, 0]);
    rpc.replace_peers([PeerEntry {
        ip: REMOTE,
        is_validator: false,
        value: 0,
    }]);
    assert_eq!(
        rpc.respond(REMOTE, &request(251, 4)).unwrap(),
        [0, 1, 1, 251, 251, 0, 4]
    );
    assert_eq!(rpc.respond(REMOTE, &request(0, 100)).unwrap(), [0, 1, 2]);
    assert_eq!(rpc.respond(REMOTE, &request(0, 99)).unwrap(), [0, 1, 4]);
    assert_eq!(
        rpc.respond(Ipv4Addr::new(10, 0, 0, 1), &request(1, 1))
            .unwrap(),
        [0, 1, 4]
    );
    rpc.retain_client(row(7));
    assert_eq!(
        rpc.respond(REMOTE, &request(7, 9)).unwrap(),
        [0, 1, 5, 7, 7]
    );
    assert_eq!(
        rpc.respond(REMOTE, &request(8, 9)).unwrap(),
        [0, 1, 6, 9, 8]
    );
    assert_eq!(rpc.respond(REMOTE, &request(8, 8)).unwrap(), fixture(7));
    for (body, message) in [
        (&[0, 1, 0][..], "Peer-only request"),
        (&[0, 1, 1, 7, 4], "invalid client block range: 7-4"),
        (&[0, 1, 2], "too many client blocks requested"),
        (&[0, 1, 3], "rate limited"),
        (&[0, 1, 4], "no client blocks to serve"),
        (&[0, 1, 5, 7, 7], "client block round too small: 7 <= 7"),
        (&[0, 1, 6, 9, 8], "client block round too large: 9 > 8"),
    ] {
        assert_eq!(
            decode_client_blocks(body, LIMIT)
                .unwrap()
                .unwrap_err()
                .to_string(),
            message
        );
    }
}

#[test]
fn timeout_link_and_successor_are_independent() {
    let mut rpc = GossipRpc::default();
    rpc.retain_client(row(7));
    let mut timeout = row(0);
    timeout.block.header.parent = Parent::Timeout {
        certificate: TimeoutCertificate {
            field: 12,
            quorum_certificate: qc(1),
            votes: vec![],
        },
        quorum_certificate: Some(qc(8)),
    };
    rpc.retain_client(timeout.clone());
    assert_eq!(rpc.cached_rounds(), Some((7, 13)));
    assert_eq!(rpc.respond(LOCAL, &request(9, 12)).unwrap(), [0, 0, 0]);
    let body = rpc.respond(LOCAL, &request(8, 13)).unwrap();
    assert_eq!(
        decode_client_blocks(&body, LIMIT).unwrap(),
        Ok(vec![row(7), timeout.clone()])
    );
    let Parent::Timeout {
        certificate,
        quorum_certificate,
    } = &mut timeout.block.header.parent
    else {
        unreachable!()
    };
    *quorum_certificate = None;
    certificate.field = u64::MAX;
    rpc.retain_client(timeout);
    assert_eq!(rpc.cached_rounds(), Some((1, u64::MAX)));
    assert_eq!(rpc.respond(LOCAL, &request(8, 8)).unwrap(), [0, 0, 0]);
}

#[test]
fn peers_are_keyed_by_octets_before_applying_capacity() {
    let low = PeerEntry {
        ip: LOCAL,
        is_validator: false,
        value: 1,
    };
    let high = PeerEntry { ip: REMOTE, ..low };
    let last = PeerEntry {
        is_validator: true,
        value: 3,
        ..low
    };
    let mut rpc = GossipRpc::default();
    rpc.replace_peers([high, low, last]);
    assert_eq!(
        rpc.respond(REMOTE, &GossipRpcRequest::Peers).unwrap(),
        [1, 2, 0, 127, 0, 0, 1, 1, 3, 0, 192, 0, 2, 1, 0, 1]
    );
    assert_eq!(
        rpc.respond(REMOTE, &GossipRpcRequest::Status).unwrap(),
        [2, 0]
    );
    rpc.set_status(Some(GossipStatus {
        hardfork_height: 1,
        latest_height: 2,
        hardfork: Default::default(),
        latest_consensus_round: Some(3),
    }));
    assert_eq!(
        rpc.respond(REMOTE, &GossipRpcRequest::Status).unwrap(),
        [2, 1, 1, 2, 0, 0, 1, 3]
    );
    let mut cfg =
        GossipConfigInner::default_for_chain(node_runtime::Chain::Testnet, vec![LOCAL]).unwrap();
    cfg.try_new_peers = true;
    cfg.n_gossip_peers = Some(1);
    cfg.root_node_ips.clear();
    let mut table = PeerTable::from_config(&cfg);
    assert_eq!(table.merge_discovered(&[high, low, last]), 1);
    assert_eq!(table.peers(), [last]);
}

#[test]
fn response_caps_and_request_wire_limit() {
    assert_eq!(GossipRpcRequest::Status.response_limit(), 120);
    assert_eq!(GossipRpcRequest::Peers.response_limit(), 10_000);
    for (start, end, units) in [
        (1, 1, 1),
        (1, 99, 99),
        (1, 100, 100),
        (1, 101, 100),
        (0, u64::MAX, 100),
        (5, 3, 100),
        (u64::MAX, u64::MAX, 1),
    ] {
        assert_eq!(request(start, end).response_limit(), units * LIMIT);
    }
    let listener = TcpListener::bind(SocketAddr::from((LOCAL, 0))).unwrap();
    let mut stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    stream.write_all(&[0, 0, 3, 233, 0]).unwrap();
    drop(stream);
    let err = GossipRpc::default().serve_one(&listener).unwrap_err();
    assert_eq!(
        err.to_string(),
        "Gossip RPC error: tcp::read_bytes over limit @@ [len: 1001] @ [max_len: 1000]"
    );
}

#[test]
fn loopback_typed_clients_and_errors_use_the_same_frame_reader() {
    let listener = TcpListener::bind(SocketAddr::from((LOCAL, 0))).unwrap();
    let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let mut rpc = GossipRpc::default();
    let mut client = row(0);
    client.attachments.push(Attachment {
        hash: [17; 32],
        bytes: vec![0x5a; 2048],
    });
    rpc.retain_client(client.clone());
    let server = std::thread::spawn(move || {
        assert_eq!(rpc.serve_one(&listener).unwrap(), request(1, 1));
        assert_eq!(rpc.serve_one(&listener).unwrap(), request(2, 2));
    });
    assert_eq!(query_client_blocks(addr, 1, 1).unwrap(), Ok(vec![client]));
    assert_eq!(
        query_client_blocks(addr, 2, 2).unwrap(),
        Err(ClientBlocksError::RoundTooLarge {
            end_round: 2,
            max_round: 1,
        })
    );
    server.join().unwrap();
}

#[test]
fn retention_uses_row_count_and_removes_the_first_round() {
    let mut rpc = GossipRpc::default();
    let mut value = row(0);
    for round in 0..150_000 {
        value.block.header.parent = Parent::QuorumCertificate(qc(round));
        rpc.retain_client(value.clone());
    }
    assert_eq!(rpc.cached_rounds(), Some((0, 150_000)));
    value.block.header.parent = Parent::QuorumCertificate(qc(150_000));
    rpc.retain_client(value);
    assert_eq!(rpc.cached_rounds(), Some((1, 150_001)));
    assert_eq!(rpc.respond(LOCAL, &request(1, 1)).unwrap(), [0, 1, 5, 1, 1]);
    assert_eq!(rpc.respond(LOCAL, &request(2, 2)).unwrap(), fixture(1));
}

#[test]
fn a_sparse_fixture_cannot_shift_heights_or_partially_update_the_sink() {
    use node_runtime::{
        AcceptAllConsensus, MemoryBlockStore, serve_one_gossip_rpc, sync_client_blocks,
    };
    let listener = TcpListener::bind(SocketAddr::from((LOCAL, 0))).unwrap();
    let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let server = std::thread::spawn(move || {
        let mut store = MemoryBlockStore::new();
        store.insert_existing(1, vec![1]);
        store.insert_existing(3, vec![3]);
        serve_one_gossip_rpc(&listener, &[], &store, None).unwrap();
    });
    let mut sink = MemoryBlockStore::new();
    let err = sync_client_blocks(addr, 1, 3, &AcceptAllConsensus, &mut sink).unwrap_err();
    assert!(err.to_string().contains("incomplete loopback batch"));
    assert!(sink.is_empty());
    server.join().unwrap();
}

#[test]
fn re_retaining_a_cached_round_does_not_clear_the_client_cache() {
    let mut rpc = GossipRpc::default();
    rpc.retain_client(row(7));
    rpc.retain_client(row(8));
    rpc.retain_client(row(9));
    assert_eq!(rpc.retained_client_len(), 3);
    assert_eq!(rpc.cached_rounds(), Some((7, 10)));

    // Duplicate delivery of the latest row, then of an older row: both are
    // already cached under their round with the same predecessor, so the
    // other retained rounds must survive.
    rpc.retain_client(row(9));
    assert_eq!(rpc.retained_client_len(), 3);
    assert_eq!(rpc.cached_rounds(), Some((7, 10)));
    rpc.retain_client(row(7));
    assert_eq!(rpc.retained_client_len(), 3);
    assert_eq!(rpc.retained_client_rounds(), vec![8, 9, 10]);
    assert_eq!(
        decode_client_blocks(&rpc.respond(LOCAL, &request(8, 10)).unwrap(), LIMIT).unwrap(),
        Ok(vec![row(7), row(8), row(9)])
    );
}

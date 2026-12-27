//! INFERRED #115 RE-012-peer-ingress. Time comparisons at 0x548388c..0x54838ac.
//! Real wire headers signed by the local fixture, no external network.
use super::*;
use hl_node::state_start::{open_from_state_file, write_state};
use node_processes::qc_cluster::BASE_UNIX_SECS;
use node115_abci::state::state_times::parse_time;
use node115_client_block_success::{Parent, QuorumCertificate, admit_timestamp};

#[test]
fn named_clock_preserves_one_nanosecond_steps_across_restart_and_checks_deadlines() {
    let (dir, mut state, cluster, _) = setup("nano-clock");
    let path = dir.0.join("trusted/state.rmp");
    let home = dir.0.join("run");
    let initial = cluster.timestamp(50);
    let ctx = &mut state.locus.ctx;
    ctx.time.packed_date = initial.packed_date as i32;
    ctx.time.seconds = initial.second_of_day;
    ctx.time.nanos = 77_000_005;
    let deadlines = state.maps.user_to_scheduled_cancel.as_mut().unwrap();
    for row in deadlines.values_mut() {
        row.t = None;
    }
    deadlines.values_mut().next().unwrap().t =
        Some(parse_time("2025-01-01T00:00:50.077000008").unwrap());
    let input = state.encode().unwrap();
    fs::write(&path, &input).unwrap();
    let block = |parent: QuorumCertificate, nanos| {
        let round = parent.fields[2] + 1;
        let mut client = cluster.build_block(Parent::QuorumCertificate(parent), round, 50, vec![]);
        let header = &mut client.block.header;
        let second = if nanos >= 1_000_000_000 { -1 } else { 50 };
        header.timestamp = admit_timestamp(BASE_UNIX_SECS + second, nanos).unwrap();
        client.block.signature = cluster.scheduled_proposer(round, 50).sign_block(header);
        let qc = cluster.attach_commit_proof(&mut client, round, round - 1, 50, &[0, 1, 2, 3, 4]);
        (client, qc)
    };
    let consensus = cluster.execution();
    let open = || open_from_state_file(ChainName::Mainnet, &home, &path).unwrap();
    let mut engine = open();
    let mut qc = cluster.genesis_qc();
    let mut pairs = Vec::new();
    let leap = block(qc.clone(), 1_000_000_000).0;
    let err = engine
        .apply_verified_clients(vec![leap], &consensus)
        .unwrap_err();
    assert!(err.to_string().contains("leap-second"), "{err}");
    assert_eq!(write_state(&engine, &home).unwrap(), input);
    for nanos in [77_000_006, 77_000_007] {
        for rejected in [nanos - 2, nanos - 1] {
            let before = write_state(&engine, &home).unwrap();
            let bad = block(qc.clone(), rejected).0;
            let err = engine
                .apply_verified_clients(vec![bad], &consensus)
                .unwrap_err();
            assert!(err.to_string().contains("not after"), "{err}");
            assert_eq!(write_state(&engine, &home).unwrap(), before);
        }
        let (client, next) = block(qc, nanos);
        pairs.push(client.clone());
        engine
            .apply_verified_clients(vec![client], &consensus)
            .unwrap();
        qc = next;
        let bytes = write_state(&engine, &home).unwrap();
        let saved = decode_named_checkpoint(&bytes).unwrap();
        let ctx = &saved.locus.ctx;
        assert_eq!((ctx.prev_time.nanos, ctx.time.nanos), (nanos - 1, nanos));
        assert_eq!((ctx.prev_time.seconds, ctx.time.seconds), (50, 50));
        println!(
            "precise restart height={} round={} prev={} now={}",
            ctx.height, ctx.round, ctx.prev_time.nanos, ctx.time.nanos
        );
        engine.persist_checkpoint().unwrap();
        drop(engine);
        engine = open();
        assert_eq!(write_state(&engine, &home).unwrap(), bytes);
    }
    let bytes = write_state(&engine, &home).unwrap();
    // The deadline is met, but its cancel waits for the begin of a period, and none
    // begins within a millisecond (RE-012-i11358-state-file-cancels).
    engine
        .apply_verified_clients(vec![block(qc, 77_000_008).0], &consensus)
        .unwrap();
    let saved = decode_named_checkpoint(&write_state(&engine, &home).unwrap()).unwrap();
    assert_eq!(saved.locus.ctx.time.nanos, 77_000_008);
    assert_eq!(saved.maps.user_to_scheduled_cancel, state.maps.user_to_scheduled_cancel);
    assert_eq!(fs::read(&path).unwrap(), input);
    drop(engine);

    // Check the read-only projection against the restarted state-file output.
    use hl_node::{engine::parse_hex_32, loopback_sync::ingress::NamedVerifier};
    use node_runtime::peer_sync::{NvInput, NvStream};
    use node115_client_block_success::ReplayPayload;
    fs::write(dir.0.join("trusted/lt_hashes.json"), sidecar().to_string()).unwrap();
    let pin = parse_hex_32(&inspect_root(&dir, ChainName::Mainnet)).unwrap();
    fs::write(&path, bytes).unwrap();
    let goal = parse_hex_32(&inspect_root(&dir, ChainName::Mainnet)).unwrap();
    fs::write(&path, &input).unwrap();
    let mut verifier = NamedVerifier::open_with_replay(
        ChainName::Mainnet,
        &path,
        None,
        Some(pin),
        115,
        Some(goal),
    )
    .unwrap();
    let (round, pair) = verifier.tip();
    let mut stream = NvStream::new(round);
    let mut session = stream.start_session(pair);
    let mut roots = Vec::new();
    for client in pairs {
        let payload = ReplayPayload::Block {
            block: Box::new(client.block),
            attachments: Some(client.attachments),
        };
        let NvInput::Block(replay) = session.accept(payload, |_| panic!()).unwrap() else {
            panic!()
        };
        let (_, verified) = verifier.step(replay, |_, _, _| panic!()).unwrap();
        roots.push(verified.unwrap().local_root.unwrap());
    }
    assert_ne!(roots[0], roots[1]);
    assert_eq!(roots[1], goal);
    println!("precise replay root={}", format_hex_32(&goal));
}

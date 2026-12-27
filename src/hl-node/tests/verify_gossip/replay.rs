//! INFERRED #115 RE-012-peer-ingress. Signed client ingress compared
//! with a separately driven state-file executor and named root projection.
use super::*;
use action_wire::{
    eip712::ChainSelector,
    user::{ContainerMode, L1Action, NamedAction, SignedAction},
};
use hl_node::{
    block_actions::encode_payload,
    client_block_sync::{encode_signed_action_bundle, wire_sig_to_consensus},
    engine::NodeBlock,
    state_start::{open_from_state_file, write_state},
};
use node_processes::qc_cluster::BASE_UNIX_SECS;

#[test]
fn named_replay_compares_the_projected_root_after_the_last_requested_batch() {
    let (dir, mut state, cluster, ip) = setup("project");
    let trusted = dir.0.join("trusted");
    let path = trusted.join("state.rmp");
    let sender = &cluster.validators[0];
    let broadcaster = &cluster.validators[1];
    let all = &[0, 1, 2, 3, 4];
    let ctx = &mut state.locus.ctx;
    ctx.height = 13;
    ctx.round = 52;
    for row in state
        .maps
        .user_to_scheduled_cancel
        .as_mut()
        .unwrap()
        .values_mut()
    {
        row.t = None;
    }
    let account = User(sender.address);
    let balances = &mut state.locus.scl.user_states.0;
    balances.push((account, balances[0].1.clone()));
    // The gate 0x3c3cfc0 refuses a bundle from any other key.
    state.c_staking.broadcasters.insert(User(broadcaster.address));
    let input = state.encode().unwrap();
    fs::write(&path, &input).unwrap();
    let cache = sidecar().to_string();
    fs::write(trusted.join("lt_hashes.json"), &cache).unwrap();
    let pin = inspect_root(&dir, ChainName::Mainnet);
    let body = L1Action::SetDisplayName {
        display_name: "reader",
    }
    .encode(ContainerMode::Map)
    .unwrap();
    let time = |round: u64| (BASE_UNIX_SECS as u64 + round) * 1000;
    let mut action = SignedAction {
        signature: [0; 65],
        vault_address: None,
        action: &body,
        is_frontend: false,
        nonce: time(54),
        expires_after: None,
    };
    let digest = NamedAction::parse(&body)
        .unwrap()
        .signing_digest(&action.context(ChainSelector::Mainnet), None)
        .unwrap();
    action.signature = wire_sig_to_consensus(&sender.sign_digest_wire(&digest));
    let bundle = encode_signed_action_bundle(std::slice::from_ref(&action), time(54), |digest| {
        wire_sig_to_consensus(&broadcaster.sign_digest_wire(digest))
    })
    .unwrap();
    // This route uses neither the gossip wire decoder nor the new replay
    // path. Check the actual changed fields before deriving either pin.
    let reference = dir.0.join("reference");
    let mut engine = open_from_state_file(ChainName::Mainnet, &reference, &path).unwrap();
    let mut expected = Vec::new();
    for round in [53, 54] {
        // The bundle has a nonce of its own, so the second block names it.
        let payload = if round == 53 {
            encode_payload(time(round), &[]).unwrap()
        } else {
            let mut payload = b"HL115CB1".to_vec();
            payload.extend([0; 16]);
            payload.extend((time(round) / 1000).to_le_bytes());
            payload.extend([0; 4 + 32 + 20]);
            payload.extend(1_u64.to_le_bytes());
            payload.extend([0; 32]);
            payload.extend((bundle.len() as u64).to_le_bytes());
            payload.extend(&bundle);
            payload
        };
        engine
            .apply_block(NodeBlock {
                height: round - 39,
                round,
                proposer_id: 0,
                tx_payload: payload,
                evm_kvs_writes: vec![],
            })
            .unwrap();
        let bytes = write_state(&engine, &reference).unwrap();
        let projected = decode_named_checkpoint(&bytes).unwrap();
        let clock = &projected.locus.ctx;
        assert_eq!(
            (clock.height, clock.round, clock.time.seconds),
            (round - 39, round, round as u32)
        );
        if round == 54 {
            assert_eq!(clock.prev_time.seconds, 53);
            // The nonce of the bundle, and that of its action.
            assert_eq!(projected.locus.ctr.vn, state.locus.ctr.vn + 2);
            assert_eq!(
                projected.maps.user_to_display_name.as_ref().unwrap()[&account],
                "reader"
            );
        }
        fs::write(&path, bytes).unwrap();
        expected.push(inspect_root(&dir, ChainName::Mainnet));
    }
    drop(engine);
    fs::write(&path, &input).unwrap();
    let (_, qc) = cluster.build_qc_chain(cluster.genesis_qc(), vec![vec![], vec![]], all);
    let (first, qc) = cluster.build_qc_chain(qc, vec![vec![]], all);
    let (second, _) = cluster.build_qc_chain(qc, vec![vec![bundle]], all);
    let peer = TcpListener::bind((ip, 4001)).unwrap();
    let rpc = TcpListener::bind((ip, 4002)).unwrap();
    let mut dry = cmd(&dir);
    dry.args([
        "--checkpoint-root",
        &pin,
        "--replay-root",
        &expected[1],
        "--dry-run",
    ]);
    let out = dry.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    for (label, goal, damage) in [
        ("match", &expected[1], false),
        ("stale", &expected[0], false),
        ("proof", &expected[1], true),
    ] {
        let (child, mut live) = send(
            &peer,
            &rpc,
            cmd(&dir).args([
                "--checkpoint-root",
                &pin,
                "--verify-batches",
                "2",
                "--replay-root",
                goal,
            ]),
            &first[0],
        );
        let mut next = second[0].clone();
        if damage {
            next.block.signature.limbs[0] ^= 1;
        }
        live.write_all(&frame(
            &encode_replay_block(&next.block, Some(&next.attachments)).unwrap(),
        ))
        .unwrap();
        drop(live);
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        let rows: Vec<Value> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        println!(
            "named replay {label} {} {}",
            out.status,
            String::from_utf8_lossy(&out.stdout)
        );
        assert_eq!(rows.len(), if label == "match" { 2 } else { 1 }, "{err}");
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(row["checkpoint_height"], 13);
            assert_eq!(row["verified_height"], 14 + i);
            assert_eq!(row["local_abci_root"], expected[i]);
            assert_eq!(row["matched_replay_root"], i == 1);
            assert_eq!(row["executed"], true);
            assert_eq!(row["execution_scope"], "named_checkpoint_subset");
            assert_eq!(row["network_root_verified"], false);
        }
        if label == "match" {
            assert!(out.status.success(), "{err}");
        } else {
            assert_eq!(out.status.code(), Some(4));
            assert!(
                err.contains(if damage {
                    "NV admission"
                } else {
                    "replay root mismatch at height 15"
                }),
                "{err}"
            );
        }
        assert_eq!(fs::read(&path).unwrap(), input);
        assert_eq!(
            fs::read_to_string(trusted.join("lt_hashes.json")).unwrap(),
            cache
        );
        assert_eq!(fs::read_dir(&trusted).unwrap().count(), 3);
        assert!(!dir.0.join("data").exists());
    }

    // Isolate the handoff after synthetic startup admission. Changing
    // the input file after admission must not replace the received state.
    use hl_node::loopback_sync::ingress::NamedVerifier;
    use node_runtime::{
        EvmCheckpointHome, StateQuorum,
        peer_sync::{NvInput, NvStream},
    };
    use node115_client_block_success::ReplayPayload;
    let last = hl_node::engine::parse_hex_32(&pin).unwrap();
    let linked = node115_abci::abci_hash::compute_linked_l1_digest(&input, &last);
    let admitted = EvmCheckpointHome::admit_state_reply(
        net_utils::AbciStreamGreeting::Kind0 {
            blob: bincode_fork::ByteVec(input),
            height: 13,
            hash: Box::new(net_utils::GreetingHash::Signatures {
                first: linked,
                last,
                left: vec![],
                right: vec![],
            }),
        },
        |vote, proof| {
            vote.height == 13
                && vote.l1_hash == linked
                && matches!(proof, StateQuorum::Left([]) | StateQuorum::Right([]))
        },
    )
    .unwrap();
    fs::write(&path, ALT).unwrap();
    let mut verifier = NamedVerifier::from_admitted_with_replay(
        ChainName::Mainnet,
        &trusted,
        admitted,
        None,
        None,
        115,
        Some(hl_node::engine::parse_hex_32(&expected[1]).unwrap()),
    )
    .unwrap();
    assert!(verifier.signed_snapshot());
    let (round, pair) = verifier.tip();
    let mut stream = NvStream::new(round);
    let mut session = stream.start_session(pair);
    for (client, root) in first.into_iter().chain(second).zip(expected) {
        let payload = ReplayPayload::Block {
            block: Box::new(client.block),
            attachments: Some(client.attachments),
        };
        let NvInput::Block(replay) = session.accept(payload, |_| panic!()).unwrap() else {
            panic!()
        };
        let (_, done) = verifier
            .step(replay, |_, _, _| panic!("unexpected gap"))
            .unwrap();
        let batch = done.unwrap();
        assert_eq!(format_hex_32(&batch.local_root.unwrap()), root);
        println!(
            "admitted replay height={} root={root}",
            batch.verified_height
        );
    }
    assert_eq!(fs::read(&path).unwrap(), ALT);
}

#[test]
fn named_replay_discards_the_private_engine_after_a_late_failure() {
    use hl_node::loopback_sync::ingress::NamedVerifier;
    use node_runtime::peer_sync::{NvInput, NvStream};
    use node115_client_block_success::ReplayPayload;
    let (dir, mut state, cluster, _) = setup("project-reject");
    let trusted = dir.0.join("trusted");
    let path = trusted.join("state.rmp");
    for row in state
        .maps
        .user_to_scheduled_cancel
        .as_mut()
        .unwrap()
        .values_mut()
    {
        row.t = None;
    }
    let input = state.encode().unwrap();
    fs::write(&path, &input).unwrap();
    fs::write(trusted.join("lt_hashes.json"), sidecar().to_string()).unwrap();
    let pin = inspect_root(&dir, ChainName::Mainnet);
    let root = hl_node::engine::parse_hex_32(&pin).unwrap();
    let all = &[0, 1, 2, 3, 4];
    let (valid, _) = cluster.build_qc_chain(cluster.genesis_qc(), vec![vec![]], all);
    let apply = |v: &mut NamedVerifier, clients: Vec<Client>| -> std::io::Result<()> {
        let (round, pair) = v.tip();
        let mut stream = NvStream::new(round);
        let mut session = stream.start_session(pair);
        for client in clients {
            let payload = ReplayPayload::Block {
                block: Box::new(client.block),
                attachments: Some(client.attachments),
            };
            let NvInput::Block(replay) = session.accept(payload, |_| panic!()).unwrap() else {
                panic!()
            };
            let _ = v.step(replay, |_, _, _| panic!("unexpected gap"))?;
        }
        Ok(())
    };
    for (payload, error) in [
        (b"unknown".to_vec(), "attachment cannot be read"),
        (
            encode_payload((BASE_UNIX_SECS as u64 + 52) * 1000, &[]).unwrap(),
            "local action envelope",
        ),
    ] {
        let mut verifier = NamedVerifier::open_with_replay(
            ChainName::Mainnet,
            &path,
            None,
            Some(root),
            115,
            Some(root),
        )
        .unwrap();
        let (batch, _) =
            cluster.build_qc_chain(cluster.genesis_qc(), vec![vec![], vec![payload]], all);
        let reason = apply(&mut verifier, batch).unwrap_err().to_string();
        println!("replay refused at round {} {reason}", verifier.tip().0);
        assert!(reason.contains(error), "{reason}");
        assert_eq!(verifier.tip().0, 50);
        let reason = apply(&mut verifier, valid.clone()).unwrap_err().to_string();
        assert!(reason.contains("replay already failed"), "{reason}");
        assert_eq!(verifier.tip().0, 50);
        assert_eq!(fs::read(&path).unwrap(), input);
    }
    fails(
        cmd(&dir)
            .args(["--replay-root", &pin, "--dry-run"])
            .output()
            .unwrap(),
        4,
        "requires --checkpoint-root",
    );
    fails(
        cmd(&dir)
            .args(["--replay-root", "abc", "--dry-run"])
            .output()
            .unwrap(),
        2,
        "32-byte hexadecimal",
    );
    // A persisted height-zero engine occupies the directory. Create
    // only its checkpoint so that the paired native EVM input stays intact.
    let engine = hl_node::engine::NodeEngine::inspect(ChainName::Mainnet, &trusted).unwrap();
    let saved = engine.persist_checkpoint().unwrap();
    drop(engine);
    let checkpoint = fs::read(saved.join("checkpoint.bin")).unwrap();
    fails(
        cmd(&dir)
            .args([
                "--checkpoint-root",
                &pin,
                "--replay-root",
                &pin,
                "--dry-run",
            ])
            .output()
            .unwrap(),
        4,
        "already has an engine checkpoint",
    );
    assert_eq!(fs::read(saved.join("checkpoint.bin")).unwrap(), checkpoint);
    assert_eq!(fs::read(&path).unwrap(), input);
}

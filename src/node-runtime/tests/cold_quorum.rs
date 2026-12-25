//! #115 0x5444cb0 / 0x59ed8f0. Reference votes from the independent
//! blake3 1.8.5 fixture in RE-012-i3927-pair23-A-gossip/votes.rs.
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::LazyLock;

use net_utils::WireSignature;
use node_runtime::{ColdQuorum, ColdSnapshot, StateQuorum, load_cold_quorum};

fn bytes(hex: &str) -> [u8; 32] {
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn quorum() -> ColdQuorum {
    ColdQuorum {
        left: vec![WireSignature::from_bytes([1; 65])],
        right: vec![WireSignature::from_bytes([2; 65]); 2],
        l1_hash: bytes("08347eacd591cca8d88e87cda875d7613bd1335081a915bf83f22a0379c288f9"),
    }
}

fn snapshot() -> ColdSnapshot {
    ColdSnapshot {
        serialized_state: b"\x81\xa6height\x2a".to_vec(),
        auxiliary: vec![0x55, 0xaa],
        word: u64::MAX,
        abci_digest: std::array::from_fn(|i| i as u8),
    }
}

#[test]
fn cold_loader_and_worker_keep_the_state_height_and_both_buffers() {
    let loaded = load_cold_quorum(
        "/fixture",
        true,
        123,
        |_| Ok::<_, ()>(Some(quorum())),
        |_, _, _| ((), ()),
    )
    .unwrap();
    let q = &loaded.payload.quorum;
    let init = Cell::new(0);
    let mode = LazyLock::new(|| init.set(init.get() + 1));
    for (i, (height, msg)) in [
        (
            0,
            "0e7d729b46361ecde6ac75439988160deeb41712348b83245fc93eeff656fff0",
        ),
        (
            42,
            "5addc13e2c22ea69457b67a763722a8ce778ea2f80702b669c8de954430c9bf6",
        ),
        (
            u64::MAX,
            "e0969ac788abf3493e959dbecee86a49fdcdb3c940db766d00112724254d37fd",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut state = snapshot();
        state.auxiliary.push(i as u8);
        state.word -= i as u64;
        let p = state.serialized_state.as_ptr();
        let aux = state.auxiliary.as_ptr();
        let mut calls = 0;
        let out = q.check_snapshot(
            height,
            state,
            |vote, list| {
                assert_eq!(init.get(), usize::from(i != 0));
                assert_eq!(vote.height, height);
                assert_eq!(vote.l1_hash, q.l1_hash);
                assert_eq!(vote.message, bytes(msg));
                match (calls, list) {
                    (0, StateQuorum::Left(rows)) => assert!(std::ptr::eq(rows, q.left.as_slice())),
                    (1, StateQuorum::Right(rows)) => {
                        assert!(std::ptr::eq(rows, q.right.as_slice()))
                    }
                    _ => panic!("wrong list or order"),
                }
                calls += 1;
                true
            },
            &mode,
        );
        assert_eq!(calls, 2);
        assert_eq!(init.get(), 1);
        assert_eq!(out.serialized_state.as_ptr(), p);
        assert_eq!(out.serialized_state, snapshot().serialized_state);
        assert_eq!(out.auxiliary.as_ptr(), aux);
        assert_eq!(out.auxiliary, vec![0x55, 0xaa, i as u8]);
        assert_eq!(out.word, u64::MAX - i as u64);
        assert_eq!(out.abci_digest, snapshot().abci_digest);
    }
}

#[test]
fn every_hash_byte_and_both_linked_inputs_are_checked_before_signatures() {
    for i in 0..34 {
        let mut q = quorum();
        let mut state = snapshot();
        match i {
            0..32 => q.l1_hash[i] ^= 1,
            32 => state.serialized_state.push(0),
            _ => state.abci_digest[31] ^= 1,
        }
        let mode = LazyLock::new(|| panic!("mode reached on mismatch"));
        let err = catch_unwind(AssertUnwindSafe(|| {
            q.check_snapshot(42, state, |_, _| panic!("list reached on mismatch"), &mode)
        }))
        .unwrap_err();
        let message = err.downcast_ref::<String>().unwrap();
        assert!(message.contains("cold quorum l1 hash mismatch: computed=L1Hash(0x"));
        assert!(message.contains(" quorum=L1Hash(0x"));
    }
}

#[test]
fn failed_lists_panic_in_order_before_initialization() {
    for fail in 1..=2 {
        let mut calls = 0;
        let init = Cell::new(false);
        let mode = LazyLock::new(|| init.set(true));
        let err = catch_unwind(AssertUnwindSafe(|| {
            quorum().check_snapshot(
                42,
                snapshot(),
                |_, _| {
                    calls += 1;
                    calls != fail
                },
                &mode,
            )
        }))
        .unwrap_err();
        assert!(
            err.downcast_ref::<String>()
                .unwrap()
                .contains("L1HashNoQuorum")
        );
        assert_eq!(calls, fail);
        assert!(!init.get());
    }
}

#[test]
fn initialization_failure_propagates_after_the_second_gate() {
    let calls = Cell::new(0);
    let mode: LazyLock<(), _> = LazyLock::new(|| panic!("mode failed"));
    let err = catch_unwind(AssertUnwindSafe(|| {
        quorum().check_snapshot(
            42,
            snapshot(),
            |_, _| {
                calls.set(calls.get() + 1);
                true
            },
            &mode,
        )
    }))
    .unwrap_err();
    assert_eq!(calls.get(), 2);
    assert_eq!(err.downcast_ref::<&str>(), Some(&"mode failed"));
}

// The peer path checks signatures before its linked digest and returns a
// recoverable error. Sharing list verification must preserve that order.
#[test]
fn peer_admission_keeps_its_own_error_precedence() {
    use net_utils::{AbciStreamGreeting, GreetingHash};
    use node_runtime::{EvmCheckpointHome, NodeError, bincode_fork::ByteVec};

    for reject in [Some(1), Some(2), None] {
        let q = quorum();
        let state = snapshot();
        let reply = AbciStreamGreeting::Kind0 {
            blob: ByteVec(vec![]), // deliberately different state
            height: 42,
            hash: Box::new(GreetingHash::Signatures {
                first: q.l1_hash,
                left: q.left,
                right: q.right,
                last: state.abci_digest,
            }),
        };
        let mut calls = 0;
        let result = EvmCheckpointHome::admit_state_reply(reply, |_, _| {
            calls += 1;
            Some(calls) != reject
        });
        assert_eq!(calls, reject.unwrap_or(2));
        if reject.is_some() {
            assert!(matches!(result, Err(NodeError::L1HashNoQuorum)));
        } else {
            assert!(matches!(result, Err(NodeError::L1HashMismatch { .. })));
        }
    }
}

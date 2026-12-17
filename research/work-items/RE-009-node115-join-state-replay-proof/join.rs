// MIT. Selected normal-return projection of #115 0x59ed8f0.
use node115_abci::{
    abci_hash::ReductionNode,
    checkpoint_replay_fixture::SupportContext,
    engine::{AbciEngine, CheckpointBlockInput, CheckpointHandoff, EngineBlock, LinkedCheckpoint},
    lt_hash::LtHashes,
    state::{AbciCheckpointBundle, AbciState, REQUIRED_REPLAY_CHAIN, restore_checkpoint},
};
use node115_abci_blake3::compute_vote_digest;
use std::{env, fs, path::Path};

type Digest = [u8; 32];

#[derive(Debug, PartialEq)]
enum Stop {
    Mismatch,
    First,
    Second,
}

// The two validator inputs are distinct copies. The height load follows equality.
fn restart(
    compact: &LinkedCheckpoint,
    saved: Digest,
    read_height: impl FnOnce() -> u64,
    first: impl FnOnce(Digest) -> u8,
    second: impl FnOnce(Digest) -> u8,
) -> Result<Digest, Stop> {
    if compact.linked_digest != saved {
        return Err(Stop::Mismatch);
    }
    let message = compute_vote_digest(read_height(), &saved);
    if first(message) == 0 {
        return Err(Stop::First);
    }
    if second(message) == 0 {
        return Err(Stop::Second);
    }
    Ok(message)
}

fn persist(height: u64, round: u64) {
    AbciCheckpointBundle {
        height,
        round,
        hardfork_version: 4,
        hardfork_height: None,
        lt_hashes: LtHashes::new(),
    }
    .save_to_checkpoint_dir(Path::new(&height.to_string()))
    .unwrap();
}

fn open(height: u64) -> AbciEngine {
    let bundle =
        AbciCheckpointBundle::load_from_checkpoint_dir(Path::new(&height.to_string()), 4).unwrap();
    let restored = restore_checkpoint(
        Path::new("."),
        height,
        bundle.height,
        bundle.round,
        bundle.hardfork_version,
    )
    .unwrap();
    AbciEngine::new(AbciState::new(restored, 73, None))
}

fn leaf(_: &AbciState) -> ReductionNode {
    ReductionNode::Leaf(std::array::from_fn(|i| i as u8))
}

fn hex(bytes: Digest) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn record() {
    persist(9999, 500);
    let mut engine = open(9999);
    let block = EngineBlock {
        prev_round: 500,
        new_round: 501,
        expected_loader_seq: 5,
        expected_copied_round: 500,
        external_votes: vec![],
        timer_eligible_heights: vec![],
        synthetic_local_root: None,
    };
    let input = CheckpointBlockInput::<u8> {
        block: &block,
        rows: &[],
        header_actions: 0,
        incoming_clock: None,
        chain: REQUIRED_REPLAY_CHAIN,
    };
    let support = SupportContext {
        weights_32: Default::default(),
        eligible_20: Default::default(),
        stored_total_20: 0,
        fraction_20: 0.5,
    };
    let result = engine
        .apply_checkpoint_block(
            &input,
            &support,
            &Default::default(),
            0,
            |_, _| {},
            |_| vec![],
            leaf,
            |state, _| {
                let mut span = b"\x81\xa6height\xcd".to_vec();
                span.extend_from_slice(&u16::try_from(state.height()).unwrap().to_be_bytes());
                Ok(span)
            },
            |_, _| 0,
        )
        .unwrap();
    let cp = result.checkpoint.unwrap();
    assert_eq!((cp.height, engine.state.round()), (10000, 501));
    let CheckpointHandoff::Queue(row) = cp.handoff(0, 0) else {
        panic!("queue skipped")
    };
    fs::write("row", row).unwrap();
    fs::write("span", cp.serialized_state).unwrap();
    persist(cp.height, engine.state.round());
    println!(
        "record 9999/500 -> 10000/501 raw={} linked={}",
        hex(cp.raw_digest),
        hex(cp.linked_digest)
    );
}

fn check() {
    let row: [u8; 40] = fs::read("row").unwrap().try_into().unwrap();
    let h = u64::from_le_bytes(row[..8].try_into().unwrap());
    let saved = row[8..].try_into().unwrap();
    let mut engine = open(h);
    assert_eq!(engine.state.round(), 501);
    let cp = engine
        .capture_restored_checkpoint(leaf, |_, _| fs::read("span"), |_, _| 0)
        .unwrap()
        .unwrap()
        .checkpoint
        .unwrap();
    let height = || engine.state.height();
    let outcome = restart(
        &cp,
        saved,
        height,
        |mut a| {
            a.fill(0);
            std::hint::black_box(a);
            2
        },
        |b| {
            assert_ne!(b, [0; 32]);
            1
        },
    );
    if outcome == Err(Stop::Mismatch) {
        println!("restart mismatch");
        return;
    }
    let message = outcome.unwrap();
    assert_eq!(
        restart(&cp, cp.raw_digest, || panic!(), |_| panic!(), |_| panic!()),
        Err(Stop::Mismatch)
    );
    assert_eq!(
        restart(
            &cp,
            saved,
            height,
            |a| {
                assert_eq!(a, message);
                0
            },
            |_| panic!()
        ),
        Err(Stop::First)
    );
    assert_eq!(
        restart(
            &cp,
            saved,
            height,
            |_| 1,
            |b| {
                assert_eq!(b, message);
                0
            }
        ),
        Err(Stop::Second)
    );
    let changed = restart(&cp, saved, || h + 1, |_| 1, |_| 1).unwrap();
    assert_ne!(message, changed);
    println!(
        "restart {h}/501 vote={} next_height={} raw_substitution=stop first_zero=stop second_zero=stop",
        hex(message),
        hex(changed)
    );
}

fn main() {
    match env::args().nth(1).as_deref() {
        Some("record") => record(),
        Some("check") => check(),
        _ => panic!("record or check"),
    }
}

"""RE-009 #3923. Reuse the primary packet's isolated cargo mutation harness."""
from replay import ROOT, base

EXTRA = (
    ("R17_clock_id", "hooks.start_clock(1)", "hooks.start_clock(0)"),
    ("R18_disable_wrong_niche", "!= 0x8000_0000_0000_0001", "!= 0x8000_0000_0000_0000"),
    ("R19_skip_begin", "sample(hooks, ApplyBlockStep115::BeginBlock, &mut events);", ""),
    ("R20_delivery_tag", "ApplyBlockStep115::DeliverSignedActions", "ApplyBlockStep115::Commit"),
    ("R21_stale_timer", "hooks.record_step(step, &mut checkpoint);",
     "let mut copy = checkpoint; hooks.record_step(step, &mut copy);"),
    ("R22_duplicate_end",
     "    let end_block_out = hooks.end_block(depth.engine, end_is_replay);",
     "    let end_block_out = hooks.end_block(depth.engine, end_is_replay);\n"
     "    sample(hooks, ApplyBlockStep115::EndBlock, &mut events);"),
    ("R23_skip_commit", "sample(hooks, ApplyBlockStep115::Commit, &mut events);", ""),
    ("R24_leak_on_unwind", "armed: !entered_replay,", "armed: false,"),
    ("R25_decrement_on_replay", "armed: !entered_replay,", "armed: true,"),
    ("R26_already_released", "depth.armed = false;\n    drop(depth);", "drop(depth);"),
    ("R27_split_copy", "&mut engine.raw_history, cutoff", "&mut engine.raw_history.clone(), cutoff"),
    ("R28_split_threshold", "if left > 31", "if left > 32"),
)


if __name__ == "__main__":
    # Each run starts from the same tracked file. The harness checks baseline
    # success and requires a test failure, rejecting mere compilation errors.
    base.ROOT = ROOT
    base.APPLY_BLOCK_RS = ROOT / "src/node115-abci/src/apply_block_115.rs"
    base.TEST_RS = ROOT / "src/node115-abci/tests/apply_block_emulation_115.rs"
    base.RUST_MUTANTS = EXTRA
    base.run_rust_mutants()

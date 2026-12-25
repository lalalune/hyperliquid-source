# RE-001 node 115: the epoch-map collect at 0x3ddb0e0

Issue 3906. Node 115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One window, 690 bytes at `0x3ddb0e0`, is reproduced by `<Vec<(u64, EpochState)> as
SpecFromIter<_, btree_map::IntoIter<u64, EpochState>>>::from_iter` compiled from `harness/` (rustc 1.95.0,
ThinLTO, jemalloc). 623 bytes are raw-equal; the 67 others lie in 17 relocation fields (10 direct calls, 6 GOT calls,
1 data reference), which `census.py --verify` resolves against the node. It is standard-library code
instantiated for a node type, so the window is registered with `dependency: rust-alloc`, not as first-party credit.

## Observations

- `L1Map<BridgeEpoch, staking::EpochState>::insert` at `0x3cdad90` calls `0x3ddb0e0` first, when a large tree
  has fewer than 32 rows. That is the demotion back to the compact form (`demote_if_small` in the harness's l1_map.rs).
- The node's rows are 0x38 bytes: a u64 key and a 48-byte value. Its value drop calls the drop glue
  that RE-008-alt-vote-trackers registered for `L1Map<Hash32, ...>` (`0x3d0a4b0`, `0x3f399d0`).
- `0x3ddb0e0` itself calls `IntoIter::dying_next` (`0x3906900`) and `drop_in_place::<EpochState>` (`0x38f6d60`).
  The harness produces the same body only when that drop stays out of line, which needed a nested value map
  (`ValidatorState` with its own maps). A lighter stand-in value (an exploration build, not logged here) inlined that drop and did not reproduce the body.

## Inferences and unknowns

- The types are layout stand-ins. Only the key width, the 48-byte value with a non-trivial out-of-line
  drop and the row size are established. `ValidatorState` and `Time` are not the node's real definitions.
- The insert at `0x3cdad90` (1,294 bytes) is **not** matched. In this harness the insert is inlined into its only
  caller (`u64_epoch`, 1,434 bytes, see offline.log). In exploration builds with more callers (not logged here) the insert stayed different:
  in both occupied arms the node first copies the value into a stack temporary, and the harness does not.
  Several source forms of the occupied arm gave the same body. This is a negative result and is not registered.

## Reproduction

```sh
env RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked \
    --manifest-path research/work-items/RE-001-node115-p06-epochstate-collect/harness/Cargo.toml --target-dir $TMPDIR/pkt3
mkdir -p $TMPDIR/pkt3o; cp $TMPDIR/pkt3/release/deps/p06epoch-*.rcgu.o $TMPDIR/pkt3o/
python3 research/work-items/RE-001-node115-p06-epochstate-collect/census.py --verify --rebuild $TMPDIR/pkt3o
python3 research/work-items/RE-001-node115-p06-epochstate-collect/census.py --verify
python3 tools/run_tests.py --only tests/test_node115_p06_epochstate_collect.py
```

`offline.log` holds the commands and outputs. This packet closes no gate.

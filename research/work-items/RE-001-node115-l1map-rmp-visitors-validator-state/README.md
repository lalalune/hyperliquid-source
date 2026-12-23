# RE-001 #3906 · MessagePack visitors of `L1Map` over the validator-state type

Component `foundation` (the `L1Map` visitor of the base crate). Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; no node execution.

## Question

[RE-001-node115-l1map-rmp-visitors-evm](../RE-001-node115-l1map-rmp-visitors-evm/README.md) showed that the `L1Map`
visitors at `0x596…–0x59c…` match once the row vector comes from the out-of-module `prealloc` helper of
RE-005-i3912-l1map-rmp-visitors. Does the same change to the [RE-008-alt-pair-contexts](../RE-008-alt-pair-contexts/README.md) harness reproduce further visitors?

## Implementation

`harness/` is the RE-008-alt-pair-contexts harness with one change (the full `diff -r` is in [offline.log](offline.log)):
`l/src/prealloc.rs` copied from RE-005, and both `L1Map` visitors taking their vector from `prealloc::rows_with_hint`.
`visitors.py` is the script of RE-001-node115-l1map-rmp-visitors-evm-user with this packet's `plan.json`; it skips every
extent already registered and checks every operand.

## Result

| Window | Bytes | Raw-equal bytes | Compiled instance (harness type names) | Direct callees of equal compiled size |
| --- | ---: | ---: | --- | ---: |
| `0x5969cc0` | 1,218 | 1,146 | `Rows<CValidator, ValidatorState>` visit_map | 7 of 7 |
| total | 1,218 | 1,146 | 1 body | |

The window is newly registered (`node115-l1map-rmp-valstate-*`, shard `foundation-l1map-rmp-visitors-validator-state.json`). The bytes that differ are
relocation fields, which stay masked; every other byte is equal. 193 other matching extents of the
same build were already registered by earlier packets and are skipped.

## Limits

- All 7 measured direct callees have the compiled size.
- The window is allocated to the abci part lists by address; the code is the `L1Map` visitor of the base crate, so it goes to `foundation` as in the earlier visitor packets.
- The harness is a clean-room model; the type names are those of the harness, not names recovered from #115.
- No gate changes.

## Replay from the repository root

```sh
N=research/work-items/RE-001-node115-l1map-rmp-visitors-validator-state
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$PWD/work/target-validator-state RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $N/harness && CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo +1.95.0 build --release --offline --target x86_64-unknown-linux-gnu)
python3 $N/visitors.py --verify --rebuild $CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps
python3 -m unittest tests.test_l1map_rmp_visitors_validator_state_115
```

The final link fails on `_rjem_*` as in RE-008; the objects are written before it. Needs pyelftools and binutils. MIT.

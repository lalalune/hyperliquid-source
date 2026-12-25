# RE-001 #3906 · MessagePack visitors of `L1Map` over the EVM user-state and book types

Component `foundation` (the `L1Map` visitor of the base crate). Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; no node execution.

## Question

[RE-001-node115-l1map-rmp-visitors-evm](../RE-001-node115-l1map-rmp-visitors-evm/README.md) showed that the `L1Map`
visitors at `0x596…–0x59c…` match once the row vector comes from the out-of-module `prealloc` helper of
RE-005-i3912-l1map-rmp-visitors. Does the same change to the
[RE-008-alt-evm-user-state-rows](../RE-008-alt-evm-user-state-rows/README.md) harness reproduce the visitors over its
user-state and book types?

## Implementation

`harness/` is the RE-008 harness with one change (the full `diff -r` is in [offline.log](offline.log)): `l/src/prealloc.rs`
copied from RE-005, and both `L1Map` visitors taking their vector from `prealloc::rows_with_hint`. `visitors.py` is the
script of the EVM packet with this packet's `plan.json`; it skips every extent already registered and checks every operand.

## Result

| Window | Bytes | Raw-equal bytes | Compiled instance (`visit_seq` over rmp `SeqAccess`) |
| --- | ---: | ---: | --- |
| `0x59948c0` | 1,050 | 990 | `Rows<User, BookUserState<PerpMarket>>` |
| `0x599a5d0` | 1,025 | 962 | `Rows<Px, Level<PerpMarket>>` |
| `0x59a6610` | 1,025 | 962 | same body as `0x599a5d0` |
| `0x59b85c0` | 736 | 702 | `Rows<User, EvmUserState>` |
| `0x59beb30` | 1,050 | 990 | same body as `0x59948c0` |
| total | 4,886 | 4,606 | 3 bodies |

All five are newly registered (`node115-l1map-rmp-evmuser-*`, shard `foundation-l1map-rmp-visitors-evm-user.json`).
The bytes that differ are relocation fields, which stay masked. 204 other matching extents of the same build were already
registered by earlier packets and are skipped.

## Limits

- `0x599a5d0` and `0x59a6610` each have one direct callee of another compiled size (`callee_sizes` in `census.json`), so
  their value type is a stand-in of the same layout; the label says so. Two windows share each of two bodies, so the
  compiled instance does not say which #115 type each copy decodes.
- The harness is a clean-room model; the type names are the harness's, not names recovered from #115.
- No gate changes.

## Replay from the repository root

```sh
N=research/work-items/RE-001-node115-l1map-rmp-visitors-evm-user
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$PWD/work/target-l1map-evmuser RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $N/harness && CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo +1.95.0 build --release --offline --target x86_64-unknown-linux-gnu)
python3 $N/visitors.py --verify --rebuild $CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps
python3 -m unittest tests.test_l1map_rmp_visitors_evm_user_115
```

The final link fails on `_rjem_*` as in RE-008; the objects are written before it. Needs pyelftools and binutils. MIT.

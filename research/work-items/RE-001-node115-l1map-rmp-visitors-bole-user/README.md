# RE-001 #3906 · MessagePack visitors of `L1Map` over the bole user-state type

Component `foundation` (the `L1Map` visitor of the base crate). Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; no node execution.

## Question

[RE-001-node115-l1map-rmp-visitors-evm](../RE-001-node115-l1map-rmp-visitors-evm/README.md) showed that the `L1Map`
visitors at `0x596…–0x59c…` match once the row vector comes from the out-of-module `prealloc` helper of
RE-005-i3912-l1map-rmp-visitors. Does the same change to the [RE-001-node115-bole-pool-drops](../RE-001-node115-bole-pool-drops/README.md) harness reproduce further visitors?

## Implementation

`harness/` is the RE-001-node115-bole-pool-drops harness with one change (the full `diff -r` is in [offline.log](offline.log)):
`l/src/prealloc.rs` copied from RE-005, and both `L1Map` visitors taking their vector from `prealloc::rows_with_hint`.
`visitors.py` is the script of RE-001-node115-l1map-rmp-visitors-evm-user with this packet's `plan.json`; it skips every
extent already registered and checks every operand.

## Result

| Window | Bytes | Raw-equal bytes | Compiled instance (harness type names) | Direct callees of equal compiled size |
| --- | ---: | ---: | --- | ---: |
| `0x5969460` | 1,213 | 1,151 | `Rows<User, book::BoleUserState>` visit_map | 4 of 6 |
| `0x59afa40` | 897 | 843 | `Rows<User, book::BoleUserState>` visit_seq | 4 of 5 |
| total | 2,110 | 1,994 | 2 bodies | |

All 2 windows are newly registered (`node115-l1map-rmp-boleuser-*`, shard `foundation-l1map-rmp-visitors-bole-user.json`). The bytes that differ are
relocation fields, which stay masked; every other byte is equal. 62 other matching extents of the
same build were already registered by earlier packets and are skipped.

## Limits

- Both windows have a direct callee of another compiled size (`callee_sizes` in `census.json`): the visitor body matches, but the row value type is a stand-in of the same layout. The labels say this.
- Both are allocated to the action-wire part lists by address; the code is the `L1Map` visitor of the base crate, so the windows go to `foundation` as in the earlier visitor packets.
- The harness is a clean-room model; the type names are those of the harness, not names recovered from #115.
- No gate changes.

## Replay from the repository root

```sh
N=research/work-items/RE-001-node115-l1map-rmp-visitors-bole-user
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$PWD/work/target-bole-user RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $N/harness && CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo +1.95.0 build --release --offline --target x86_64-unknown-linux-gnu)
python3 $N/visitors.py --verify --rebuild $CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps
python3 -m unittest tests.test_l1map_rmp_visitors_bole_user_115
```

The final link fails on `_rjem_*` as in RE-008; the objects are written before it. Needs pyelftools and binutils. MIT.

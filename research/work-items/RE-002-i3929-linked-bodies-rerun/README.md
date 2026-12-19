# RE-002-i3929-linked-bodies-rerun: does the "19 of 1,451" linked-body figure of #3929 still hold?

- Component ID: none (#3929 Status, "Of 1,451 first-party functions in the linked `hl-node`, 19 have the bytes of a #115 function")
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: `src/hl-node` at `662ff9571f` (origin/main `62e85cec91` plus a lane packet that touches no source).
  The original measurement is [RE-002-node115-integrated-node-linked-bodies](../RE-002-node115-integrated-node-linked-bodies/README.md) at `f6cb654a5`
- Claim status: observation. The figures are **lower bounds**, because the method's own self-match control fails on today's build (see below)
- Scope included and excluded: the release and ThinLTO builds of `src/hl-node`. This packet uses `linked_bodies.py` from the original packet
  unchanged (`rerun.py` imports it) and leaves that packet's `records.json` untouched. It requests no gate and no byte windows.

## Result

| First-party code in `hl-node` | Release, `f6cb654a5` | Release, now | ThinLTO, `f6cb654a5` | ThinLTO, now |
| --- | ---: | ---: | ---: | ---: |
| Functions | 1,451 | 2,045 | 1,325 | 1,876 |
| Bytes | 1,179,928 | 1,834,237 | 1,204,124 | 1,918,486 |
| Equal outside address operands | 19 (5,836 B) | 26 (6,919 B) | 29 (7,508 B) | 44 (10,042 B) |
| ... and references correspond | 4 (2,403 B) | 6 (2,677 B) | 8 (2,608 B) | 9 (2,714 B) |
| Registered first-party windows reached (consistent) | 4 of 12,103 | 14 of 23,121 | 546 of 12,103 | 529 of 23,121 |

Of the release functions whose references correspond, the 4 earlier ones remain, and two are new:

- `node115_base::time::unix_millis` (168 B, `0x1567990` and `0x3d4f3e0`).
- `<global_constants::chain::Chain as Display>::fmt` (106 B, `0x1778c60`). The original packet removed a `ChainDisplay::fmt` match
  at `0x5aabaf0` because it prints another enum's names. The method compares only the first 4 bytes of a constant, so this new
  match is not verified either.

All 74 recorded first-party placements replay on #115 (`rerun.py` with no arguments).

The linked node grew by about 600 first-party functions. The share of them that carries #115 bytes stays below 1.5%, so the
issue's point still holds: the byte windows describe packet builds, not the node that would be delivered.

## The self-match control fails

`linked_bodies.py --self-match` on the new release build reports `18262 bodies, 2183 lost, 0 not decoded`. At `f6cb654a5` it
reported 5,661 bodies and 0 lost. All 2,183 lost functions match themselves outside address operands. They are lost in the
reference stage, and the losses cascade up to `main` and `_start`.

The cause is new native code. `hl-node` now links librocksdb (the `src/node115-db/vendor` crates entered its lock). 1,179 functions
have a call or jump operand that `Elf.names` classifies as `unresolved`, and there are 6,737 distinct targets. The most common
targets fall inside another FDE, for example `0x7167d4` in `rocksdb::CompactionJob::ProcessKeyValueCompaction...` and
`0x853eef` in `rocksdb::VersionEdit::EncodeTo`. These are jumps into the middle of GCC hot and cold function fragments. Others
are libgcc helpers without an FDE, such as `__popcountdi2` at `0xe45a90`.

`same_reference` treats any `unresolved` pair as different, even in a file compared with itself. So every function that reaches
such a target, directly or through callees, is dropped. The rule only removes pairs, so the counts above are lower bounds. Do
not quote them as exact.

## Reproduce

```sh
export CARGO_HOME=$(mktemp -d)
CARGO_TARGET_DIR=$PWD/work/rel cargo +1.95.0 build --manifest-path src/hl-node/Cargo.toml --offline --locked --release
CARGO_PROFILE_RELEASE_LTO=thin CARGO_TARGET_DIR=$PWD/work/thin cargo +1.95.0 build --manifest-path src/hl-node/Cargo.toml --offline --locked --release
o=research/work-items/RE-002-node115-integrated-node-linked-bodies
p=research/work-items/RE-002-i3929-linked-bodies-rerun
python3 $o/linked_bodies.py --self-match work/rel/release/hl-node      # fails: 2183 lost (the finding above)
python3 $p/rerun.py --run release=work/rel/release/hl-node thin-lto=work/thin/release/hl-node
python3 $p/rerun.py                                                    # replay only; needs Python and Capstone
```

Both builds were made with rustc 1.95.0, offline and locked, in 2m10s each on 8 jobs. Executable digests depend on the checkout
path, so they are recorded in `offline.log`, not pinned. The captured node was not executed.

## Next step

Make `Elf.names` resolve a target inside an FDE as (host function, offset) and compare it through the host pair. Resolve
FDE-less symbols by name. Then require `--self-match` to report 0 lost again before quoting exact figures.

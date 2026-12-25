# RE-012 #11361 · Exchange status from a height-pinned image

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `847db11145576bce72a6d590773ac9ff9b2f2e98`.
The [earlier packet](../RE-012-node115-i11361-pair-a/README.md) found
eight missing active statuses in 15 comparisons. Its historical probe,
raw negative results and target model are unchanged. The new source
method [InfoStateSnapshot::apply_exchange_status](../../../src/info-api/src/exchange_status.rs)
accepts a caller-supplied compact or expanded image at the snapshot height.
The real InfoApiServer handler matches the 15 modeled bodies on each
layout. The independent hl-node HTTP engine still has the original gap.

## What the bytes show

[Raw records](replay.txt) list ten CIE-checked FDE ranges, whole-range
hashes and 309 selected instructions. Values below are linked ELF VAs.
The selected paths assume ordinary returns, successful allocations,
SysV callee saves, nonaliasing helper outputs and memcpy at the dynamic
slot `0x64df508`. Untraced paths and helper side effects remain open.

* At `0x5a6c058` the first input is cloned to stack +0x1240. The clone
  reads the current clock at `0x55ebc19..0x55ebc28` as a dword at +0x68
  and qword at +0x60. They move through stack +0x1f8/+0x1f0 to
  +0x1768/+0x1760. The 0xba0-byte copy from +0x1700 at `0x55f1fef`
  keeps all three words. At `0x55f1f57..0x55f1f6c` the deadline dword
  and qword move directly between +0x429c/+0x4294 in both buffers.
* The outer caller copies 0x42c8 bytes and passes the copy to
  `0x548ce30`. At `0x548d6dd` it reads 16 bytes at +0x60 into
  stack +0x80. The 0x1700-byte copy from +0x20 to +0x1720 keeps
  the current clock at +0x60. The deadline qword and dword at
  `0x548d495..0x548d4aa` reach stack +0x6524/+0x652c. The final
  0x4e38-byte copy starts at +0x1720, giving deadline +0x4e04.
  Both clocks retain the nanosecond word.
* Extending the [box trace](../RE-008-output-setter-state-115/README.md),
  `0x5a6c10a` places the result at +0x1690, or +0x450 in the runner
  input. Tag 2 at `0x5a6c0e0` passes through slot `0x64e80e8` to
  `0x38c6590`. Its tag-2 branch copies a 0x420-byte prefix headed by
  2 into the 0x450-byte return. In `0x5a08720`, taking the branch at
  `0x5a0876a` when expanded +0x1c58 differs from 1 leads to the
  tag-2 check at `0x5a087a2` and the sentinel write at `0x5a08798`.
  That selected path returns without replacing the box. The caller's
  `0x5a6c188` equality edge skips the drop calls.
* The 0x470-byte value is copied to stack +0x628 immediately after the
  zero at +0x620 in `0x567bd50`. Its 0x478-byte copy to +0x6a8 gives
  box offset 0x6a8 + 8 + 0x450 = 0xb00. The explicit replacement
  copies in `0x567bc40` and `0x567bb70` cover +0x28..+0x130 and
  +0x158..+0x400 respectively before the full 0xb28-byte copies.
  Neither explicit replacement includes the box slot. After the
  16-byte header at `0x5a6c2be`, the caller passes the inner pointer
  at `0x5a6c31e`. The guarded reader uses +0xb00 at `0x2a42b56`
  and `0x2a42c71`. Both calls to `0x2b7c760` compare signed date,
  unsigned second and unsigned nanosecond in that order. This is
  layout correspondence. Object identity across dispatch remains open.

## Source boundary and next question

The method validates length, height and both clocks before changing the
two response fields. Invalid date flags, seconds and nanoseconds are
local input refusals. The caller owns chain selection and publication.
At equality, the list clears. The separate vault wall clock stays
unchanged. The [replay integration test](../../../src/info-api/tests/exchange_status_clocks.rs)
also checks equality, an older incoming timestamp and one nanosecond past
the deadline after applying `advance_expanded_checkpoint`.

At the baseline, `src/hl-node/src/block_actions.rs` divides the client
nanoseconds by 1,000,000 when planning actions. ReplayLedger stores
and restores milliseconds. NodeEngine initializes AbciState through
`new_abci_state`, and `http_server.rs` passes None with the ledger time.
The separate `node115-abci` post-restore constructor reads +0x60/+0x6c
but omits +0x4294. The hl-node checkpoint-root reduction identifies
field 16 at +0x4294 but publishes no image to that HTTP handler.
An engine fix needs to identify the guarded state shared with that
reader across startup and subsequent block updates, including writers
of +0x4e04 and the height at which the update becomes visible. Inferring
the deadline or submillisecond part from a ledger timestamp would lose
the distinction tested here. No live engine, all-path equivalence,
full checkpoint restore, module completion or gate change is claimed.

## Evidence

- Change types: non-ui
- Test results: 176 source tests passed. Both layouts produced 15/15 byte-exact HTTP 200 bodies, six local refusals and three distinct wrong-lane replies each. Six one-bit displacement mutations in memory failed the static checks.
- Proof of change: [verify.py](verify.py) checks the target digest and relevant operands, pins the older replies file and checks every compact input hash. Synthetic expanded views contain just the selected fields and adjacent controls. [probe.rs](probe.rs) calls the source projection and handler. The frozen null-only comparison remains 7/15.
- Runtime logs: [offline test and build commands](validation.log) and [static trace and replies](replay.txt). The validation log shortens local paths. Only source-built Rust ran. The existing global-constants unused-import warning remains.

From the repository root with Rust 1.95.0 and Python Capstone 5.0.7:

```sh
p=research/work-items/RE-012-node115-i11361-status-clocks
o=work/i11361-status-clocks
cargo +1.95.0 test --offline --locked -j1 --manifest-path src/info-api/Cargo.toml --target-dir "$o/target"
cargo +1.95.0 build --offline --locked -j1 --manifest-path src/info-api/Cargo.toml --target-dir "$o/target"
rustc +1.95.0 --edition 2021 "$p/probe.rs" --extern info_api="$o/target/debug/libinfo_api.rlib" -L dependency="$o/target/debug/deps" -o "$o/probe"
python3 -B "$p/verify.py" > "$o/replay.txt"
cmp "$p/replay.txt" "$o/replay.txt"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

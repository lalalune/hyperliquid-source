# RE-002 · Tokio task abort callbacks

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static checks only. Neither the probes nor the captured program ran.

## Result

The [linked image](linked-code.bin) reproduces all 51 registered
drop_abort_handle FDEs with compiler digest
`56c9b5d9512838a21f9d30230d31f3e6e1bd27a840101400ef082d2d52762784`
in the frozen ledger. Each 58-byte method had 42 equal bytes before
placement. The final comparison includes all 2,958 bytes, up from
2,142, without masks. The [log](offline.log) lists each exclusive
address range and helper prediction. The [report](linked-comparison.json)
contains all 204 field resolutions, disjoint witnesses and controls.

## Method and limits

* The existing [driver probe](../RE-002-node115-tokio-driver-link/probe/)
  emits the matching Tokio 1.53.1 callback. Its task vtable has seven
  function relocations. Their full compiler names establish the
  positions of poll, drop_join_handle_slow, drop_abort_handle and shutdown.
  Each measured entry occurs in exactly one RELATIVE slot. All seven
  sibling targets are required to be FDE starts. The generic task
  layouts and concrete type identities remain unresolved.
* For each vtable the poll, slow join drop and shutdown entries are
  outside the measured set. Follow an optional five-byte jump and
  decode each entire sibling FDE. Exactly two external direct branch
  targets are common to the three methods. Exactly one is a shutdown
  tail jump. Use this destination for the compiled task drop field,
  then test the other shared destination as a negative control.
  The 51 predictions cover 49 distinct targets. The measured
  callback's branch never determines its own destination.
* The other three compiler symbols match exactly in a separate
  [worker FDE](../RE-002-node115-tokio-scheduler-link/) at 0x5ce3d00.
  Its raw and linked hashes, field positions and destinations check
  against that earlier proof. The two data pointers and panic slot
  are common to every callback.
* [Independent verification](verify.py) recovers all 357 vtable
  pointers with GNU readelf and checks each direct opcode, displacement,
  held-out sibling digest and compiler body hash. Moving each field by
  eight bytes produces 204 rejected images and 217 differences. The 51
  alternate targets change 202 byte positions. All 2,958 single-bit
  mutations fail equality.

This packet increases raw equality in previously registered intervals.
It leaves helper bodies, other monomorphizations, dependency versions
and whole-program equivalence open.

## Offline replay

Follow the [driver build](../RE-002-node115-tokio-driver-link/README.md#offline-replay)
including Rust 1.95.0, upstream licenses and the two locked build roots.
The replay requires Python 3.14, Capstone 5.0.7, pyelftools 0.33 and
GNU readelf. Run from the repository root in each build environment.

```sh
p=research/work-items/RE-002-node115-tokio-abort-link
ledger=$(mktemp)
git show a33014b355f5db34786f6a688399d6d453874853:research/byte-windows.json > "$ledger"
python3 -B "$p/rebuild.py" --registry "$ledger" --target-dir "$CARGO_TARGET_DIR"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Registration on main

At 4bd4b87b4, Wave 20's consolidation replay raised
`registered Wave-20 windows differ from the merge plan` when the 51
full 58-byte methods replaced the earlier partials. Its closed list
of placement packets could only replay the earlier single harness
callback. The additional entry pins the report and linked code,
checks the 51 distinct vendored IDs and reuses the original compiler
hash, field-control and target-digest checks.

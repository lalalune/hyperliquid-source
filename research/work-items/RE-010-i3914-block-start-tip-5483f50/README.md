# RE-010 #3914: block-start sibling `0x5483f50` (step_block with a tip store)

Component `l1-shared` (issue #3914, gate `identity`). Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is never executed.
Base commit `eee9bf78ac`. Ends are exclusive.

## Result

The probe (a copy of [RE-010-node115-begin-block-identity](../RE-010-node115-begin-block-identity/) with one more state
type) rebuilds the complete FDE `0x5483f50..0x5484663` (1,811 bytes) in every non-relocation byte: 1,655 of 1,655, with
156 bytes masked in 39 four-byte fields whose destinations are checked on both sides. Two builds have identical `.text`;
28 one-bit mutations of unmasked target bytes are all rejected. Commands and output: [offline.log](offline.log).

## Observations

- `0x5483f50` has the same instruction sequence as the matched `step_block` `0x5483850` except for field offsets,
  callees and five extra instructions right after the `simulate_panic` test: the saturated height goes to +0x1310, then
  the 12-byte time argument to +0x1318, with the 4-byte word at +0x1320 stored before the 8-byte word at +0x1318.
- Its state offsets: time +0x60, previous time +0x6c, height +0x28, round +0x30, +0x1978, +0x1a98, chain byte +0x170a,
  panic record +0x4518 (flag +0x4520), schedule rows +0x4c30, bucket guard +0x4d08 (period) and +0x4d10 (last bucket).
- Callees that differ from `0x5483850`: the timed closure `0x54a9c70` and the row collection `0x5b2f290`. Both are
  compared only at the call boundary (opaque), as in the sibling packet.

## Inferences and build device

- The tip is modelled as `Tip { height: u64, time: NaiveDateTime }` written after the panic check. Field and type names
  are ours.
- Every plain source form tried (field stores, a struct literal, constructors, setters inside or outside the crate, a
  local copy, `clone`, `and_utc`, `NaiveDateTime::new`) gives the right size with the two time stores in the opposite
  order: in LLVM the memcpy is chained after the height store. The probe puts a `compiler_fence(SeqCst)` between the
  height store and the time copy. It emits no instruction; it only separates the two stores for the instruction
  scheduler. It is a build device standing in for whatever separates them in the node, not a claim that the node calls
  `compiler_fence`. The negative variants are listed in the l1-shared-p01 notes, not in this packet.

## Limits

- The same opaque callees and pinned slots as the sibling packet (closure and in-place collection bodies, schedule lookup,
  observer creation, `probe/lock` as a stand-in mutex). Their own bytes are not claimed here.
- Unwind is not compared in this packet (the bulk unwind run covers matched windows).

## Reproduce

```
python3 research/work-items/RE-010-i3914-block-start-tip-5483f50/verify.py
python3 research/work-items/RE-010-i3914-block-start-tip-5483f50/register.py
```

`--write` regenerates `records.json` and `body.bin`; without it the run fails on drift.

## #3914 follow-up on block-start ordering

Base 8631a4cd442. The [Rust transition](../../../src/l1-shared/src/block_start.rs)
covers the three #115 entry points through the first timed-work or pending-row
call, stop, or standalone return. All observations use the target digest above.

[362 fixtures](starts.tsv) use indices into [packed clocks](clocks.tsv).
The [static interpreter](start.py) checks each layout twice under distinct
stack and heap fills. Only the time measurement call returns a synthetic
value. The timed closure, panic and pending-row hooks capture arguments
and stop. Neither the captured node nor a rebuilt probe runs.

- The three layouts agree in all 2,172 traces. Per layout and fill there
  are 124 work calls, 126 skips, 36 explicit panics and 76 division faults.
  Both 32-bit and 64-bit division paths are reached.
- A strictly later timestamp rotates the clocks. Saturating height, cleared
  phase and three copies of the round precede the stop test. At the new
  height, an odd switch byte stops unless the chain byte is 3. Even and
  noncanonical switch bytes test the actual bit mask. Changing that mask or
  the selector in interpreter memory changes the exit in all six controls.
- The tip in 0x5483f50 records the incoming time after this test. Division
  by a zero period leaves that write visible. Rust returns errors at both
  boundaries so the preceding stores can be inspected.
- The bucket uses incoming time, including when the stored clock is later.
  At a work call the clock captures are the argument and the old current
  clock. A skip installs phase Some(0). Both step wrappers pass the stored
  time to the pending-row lookup. The compact Rust state represents the
  three round copies by one value.

[Operand replay](operands.py) uses two fresh scratch builds of this probe,
including its scheduling fence and opaque callees. The original probe gives
`base/src/lib.rs:87:13` and `src/main.rs:76:13`. The scratch source puts
the two existing statements at the target file, line and column, including
a source prefix remap for the panic site. These are input constraints.
The compiler emits the Location records. There are no binary edits.
All 36 previously unrecorded [data references](operands.tsv) compare,
including full paths and the 40-byte Once tables. Four 75-byte method
bodies each agree outside three four-byte relocation fields. Their own
call destinations remain outside this comparison.

Of 5,252 bytes in the three parents, 4,805 agree before placement and all
4,792 fixed bytes agree after separating the 115 four-byte fields. This is
a probe comparison. The independent Rust state projection is tested for
behavior only. The work, observer, row collection and later state updates
remain outside that projection. No ownership or gate change.

Reproduce the [interpreter log](start.log), [build log](operands.log)
and [Rust replay](../../../src/l1-shared/tests/block_start_115.rs)
from the root with Python 3.14.10 and rustc 1.95.0.

```sh
p=research/work-items/RE-010-i3914-block-start-tip-5483f50
python3 -B "$p/start.py" | diff -u "$p/start.log" -
python3 -B "$p/operands.py" | diff -u "$p/operands.log" -
cargo +1.95.0 test --locked --offline --manifest-path src/l1-shared/Cargo.toml --target-dir "$PWD/work/block-start-test"
```

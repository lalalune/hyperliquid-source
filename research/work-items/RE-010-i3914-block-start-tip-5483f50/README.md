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

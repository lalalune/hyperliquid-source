# RE-008 · #3926 · Execution state publisher with its snapshot inlined (0x4dfe6d0)

- Component: consensus. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: #115 has a second publisher of the execution state, for another state type. What source compiles to it?
- Claim status: observation for bytes, destinations, constants and unwind records; inference for names and source shape. No
  gate is requested.

## Findings

The #115 FDE 0x4dfe6d0..0x4dff979 (4,777 bytes) is equal outside its 68 relocation fields (4,529 bytes raw equal), and equal
in full after S + A - P. Its unwind record and exception table are equal too.

It is the step of [0x2af7150](../RE-008-node115-c3926-execution-publisher/README.md) with the body of
[0x2af6580](../RE-008-node115-c3926-execution-snapshot/README.md) inside it: same labels, same lines of
`node/src/consensus/execution_state.rs` (128:34, 138:29, 139:30, 153:30, 155:30), same history limits. What differs:

- The state is larger, with its fields at other offsets ([exec/lib.rs](source/exec/lib.rs)).
- The entries of the peers are collected into an `L1Map` of 12-byte entries by address, through 0x4d55e30.
- The places sent at 153:30 are read from the state by [seats/list.rs](source/seats/list.rs).
- The counted send of the 176-byte snapshot is inlined to the end, down to the block list of tokio (0x581aeb0).

Source shape fixed by the match. Each row is a control in the verifier except the last two, which are trials:

| Change to the model | Effect |
|---|---|
| three variants in the chain enum, not two | same size, other instruction order |
| no second caller of the function that collects the entries | 4,781 bytes |
| the viewer passed to the lookup by reference | same size, other stack slots |
| the sorted rows of the `L1Map` not moved before their length is tested | 4,793 bytes |
| the message not moved into the counted send | 4,746 bytes, one copy less |
| the addresses returned from both arms | same size, other instructions |
| counted send marked `#[inline]` | 4,777 equal bytes, but one drop function where #115 calls two (0x5a52040, 0x4df9c30) |
| counted send without `#[track_caller]` | not inlined: over the link-time limit by one argument |

The two drop functions show that the counted send was compiled in another codegen unit and inlined at link time.
`#[track_caller]` also stands in the [sibling sends](../RE-006-i3911-transport-dec24-metered-sends/README.md).

## Limits

- Only this function is compared. Callees are bound by address; most are stand-ins, and their bodies prove nothing here.
- `unused` in [exec/publisher.rs](source/exec/publisher.rs) is a second caller that the link step drops. Something in #115 has
  the same effect; what it is is not known.
- `#[track_caller]`, the helper `count_and_send` and the `ManuallyDrop` moves are one way to get these copies and this
  inlining. The original expressions are not known.
- `State` names only the fields used here. The meaning of the 12-byte entry is not established. Names are inferred.
- The unit layout is part of the model. The `bulk.rs` files and the functions marked as scaffolding only steer it.

## Reproduce from the repository root

Needs rustc 1.95.0, cargo, pyelftools and the vendored crates. No registry, network or captured execution. Takes about 40 seconds.

```bash
P=research/work-items/RE-008-node115-c3926-execution-publisher-snapshot
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[validation.txt](validation.txt) is its output: two clean builds, one flipped bit in every byte, changed operands, and six
source edits that must not match. [Comparison](records.json), [unlinked body](rebuilt.hex).

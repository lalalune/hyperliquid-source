# RE-008 · #3926 · Latency sampler

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Which latencies does `node/src/consensus/latency_samplers.rs` record, under what names
and how often? What source compiles to that?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) has the two-build comparison with
837 corruption controls, the source control and the crate tests. Repository checks run separately.

Proof of change: [Function](source/node.rs) with [the types it uses](source/rules.rs),
[comparison](records.json), [unlinked body](rebuilt.hex).

Runtime logs: [Rust tests and static ELF comparison](validation.txt).
No captured execution, private keys, chain data or networking.

## Findings

The whole #115 FDE 0x57e73d0, 837 bytes, is equal outside its 28 relocation fields and
equal in full after S + A - P.

| Sample | Name after `consensus/` | First flag | Second flag, recorded about once in 50 |
|---|---|---|---|
| State input, 18 kinds | `HandleStateInput::{:?}` | yes | no |
| All state inputs | `HandleAllStateInputs` | yes | yes |
| Block gap | `BlockGap` | no | no |
| Wall clock block gap | `WallClockBlockGap` | no | no |
| Transaction commit | `TxCommit` | no | no |
| Expensive status | `ExpensiveStatus` | yes | no |

- The name is built on every call, also when the sampler exists.
- The sampler is found or made in a sorted map keyed by the sample. It is made even when the
  value is then skipped.
- Each recorded value has a count of 1. Skipped values are not made up for with a larger count.

The verifier also compares the jump table, both format templates, the two name constants kept
in read-only data and the source location, line 38 column 21.

## Limits

- The map functions 0x4dcca20 and 0x4da64e0 are bound as call targets only. Their bodies do
  **not match yet** and are not registered. The model's `entry` leaves out the step that
  turns a full ring into a tree.
- The random choice, the sampler's constructor and its `record` are stand-ins. "About once in
  50" rests on the argument 50 and the role inferred for 0x1562120, which is not compared here.
- What the two flags do inside a sampler is read from the disassembly of 0x4da64e0, not
  matched: the first sets an option to 0.25, the second sets a bool.
- The 18 kinds of state input are established only as a count. Their names are not.
- The function has no direct callers. It is named by the slot 0x64e8728.
- Source locations are checked in #115. The model is another file, so its own differ.
- Type and field names are inferred. Unwind tables were not compared.

If the sample is matched by value instead of by reference, the function is 823 bytes. The
verifier checks this as its source control.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-27
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
```

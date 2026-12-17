# RE-008 #3926 consensus timeout admission and signer rounds

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 3805bc880304212c5ede7934e7858375fab1deba. Independent MIT Rust.

## Reproduce

At repository root, with versions in trace.log and after.log.

```sh
p=research/work-items/RE-008-node115-hotstuff-vote-and-qc/timeout-signer-round
python3 "$p/trace.py" | diff - "$p/trace.log"
cargo test --manifest-path src/node115-consensus/Cargo.toml --offline --locked
make verify catalogue-check
```

## Evidence

Change types: non-ui
Proof of change: before.log retains the base compiler errors for the new
timeout_ingress test. voting.rs now connects the signer guard, admission,
full QC update and ordered store. The old separate calls lacked the guard
and per-key update.
Test results: 59 passed. Static checks detected 36/36 single-bit changes.
The four decoded unsigned instructions agreed with the Rust expression on
343/343 triples including bit 63, equality and maximum words.
Runtime logs: after.log contains offline Rust stdout and check tails.
trace.log records raw VA instructions, readelf FDE bounds, hashes and slots.

## Implementation and comparison

0x2e08b90 searches state+818 hex using input+80..93. Tree memcmp and
ring helper 0x24cbe80 converge on the +30 unsigned comparison. JBE
0x2e08f18 exits before 0x2786a20 even for a corrupt equal-round message.
The wrapper copies e0 bytes on success. Its output at rsp+180 is
reassembled at rsp+2a0, so +318 is timeout round and +320..333 is signer.
The error niche returns before QC processing. See adjacent highest-qc-retention
for the AL result of 0x2e08750. True skips the store, including when a QC
advances from equality. False reaches 0x2e090f7 even on highest-QC replacement.

The +988 map entry uses the 20-byte signer. 0x2421f40 supplies zero on
vacancy in the tree and ring paths. 0x2e09117..132 stores
max(previous, min(state+ae0, timeout round)). This cap applies only to
the per-key word. Ring insertion uses 0x24bab70 and replacement copies
all e0 bytes to slot+18. The tree equality arm shares the replacement
copy. Rust keeps logical signer order and the full modeled TimeoutEntry.

## Limits

Existing rows must represent a sorted unique map. Recovery is a synthetic
test boundary. No captured execution, allocation/layout equivalence,
helper closure, compiled window, normalization, registration or gate.
Hashes in after.log describe this revision. Next connect the call at
0x2e097b2 to the stake and TC transition.

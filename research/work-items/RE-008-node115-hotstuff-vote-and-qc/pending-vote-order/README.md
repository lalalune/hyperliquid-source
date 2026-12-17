# RE-008 #3926 consensus pending vote order

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base a1cd65a49ef9c4cc47c015899e76712bfc93f22b. Independent MIT Rust.

## Reproduce

Run at repository root with versions in trace.log and after.log.

```sh
p=research/work-items/RE-008-node115-hotstuff-vote-and-qc/pending-vote-order
python3 "$p/trace.py" | diff - "$p/trace.log"
cargo test --manifest-path src/node115-consensus/Cargo.toml --offline --locked
make verify catalogue-check
```

## Evidence

Change types: non-ui
Test results: 54 passed, 21/21 one-bit instruction changes detected.
Proof of change: before.log records the first compiler error with --test
vote_order on the base. The model previously required an assembled map.
Now load_pending_ring in src/node115-consensus/src/voting.rs imports
physical slot order for try_vote and ancestor lookups. Tests exercise
all six splits with and without head reduction, spare matching rows,
prefix-equal keys differing at byte 31, malformed bounds, duplicate and
reversed keys, and failure of the first of two maximum-round matches.
Runtime logs: after.log contains offline Rust test stdout and check tails.
trace.log retains static VA disassembly, FDE hashes and mutations.

## Implementation and comparison

At 0x2e07a92 state+2c0 hex selects tree for 1<<63, otherwise capacity.
The ring uses base/head/count at +2c8/+2d0/+2d8. After one conditional
subtraction the scan consumes min(count,capacity-head) rows then the
prefix, stride 0x198. At 0x2e07c22 the QC sentinel picks row+70 over
+c0. Saturated successor equality at 0x2e07bb6 exits with row+20.
0x238f9a0 instead follows left children then in-order successors with
32-byte keys and 0x178-byte values. Equality at 0x2e07c53 joins the
same validation path. Neither exit retains a retry on missing batches.

Parent lookups at 0x2e07e6e and 0x2e07ea6 support ascending byte order.
The tree advances while memcmp(query,key,32)>0. Ring search first
compares the wrapped prefix pivot then halves the selected slice,
retaining the lower index for a greater midpoint key. Thus the existing
BTreeMap first match is consistent for valid sorted unique snapshots.
The adapter checks this invariant before replacement. Rejecting invalid
input is a model guard, not a native error claim. Callers supply decoded
headers with block_hash equal to the row key. No raw memory decoding,
hash derivation, execution of the capture, compiled comparisons, masks,
registration or gate. Next examine which QC fields survive replacement.

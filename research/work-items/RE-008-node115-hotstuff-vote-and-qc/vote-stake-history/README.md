# RE-008 #3926 consensus vote stake history

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 9aaa9f4cd0497d05627f5e1d6c8b3dc4e164bd8a. Independent MIT Rust.

## Reproduce

From root with the locked crate and versions in the logs, static only.

```sh
p=research/work-items/RE-008-node115-hotstuff-vote-and-qc/vote-stake-history
python3 "$p/trace.py" | diff - "$p/trace.log"
cargo test --manifest-path src/node115-consensus/Cargo.toml --offline --locked
make verify
make catalogue-check
```

For before.log use the new tests/vote_stakes.rs with base voting.rs
and append --test vote_stakes. Only compiler errors retained. after.log
contains test stdout and shared check tails. Existing vendor warnings omitted.

## Evidence

Change types: non-ui
Test results: 48 passed, 18/18 instruction edits detected. Shared verify failed
on risk-candidate-scan and catalogue-check on README.md.
Proof of change: the base required preselected keys and could not distinguish
missing history. The new provider exercises both existing history and map
representations through try_vote, including warning wrap, a spare key, a
last-byte miss, zero weight and a conflicting validator count index.
Runtime logs: before.log, after.log and trace.log (offline only).

## Implementation and comparison

trace.py verifies ELF RELATIVE slots and FDEs, with raw VA excerpts from
0x2e07a00 and whole helper disassembly. At 0x2e0840d the word at rsp+480
feeds 0x595e5c0. The warning branch increments +68 and rejoins lookup.
Below saturating base+2000 the query stays at base, otherwise it uses
max(base, round-200). History floor semantics use the existing
RE-008-node115-nested-certificate-decision provider and its range model.
Tag 28 hex reaches cleanup at 0x2e0855c. Only 2e hex passes the pointer
at result+8 and 20 bytes from state+bc0 to 0x4d3e310. Tree equality or
ring search success is sufficient. No weight or count index read on hit.
AL false exits before the timeout at 0x2e0845d. Rust reason names are
inferred diagnostics for shared native exits. Fixed sets remain supported.

## Limits

No native execution, compiled comparison, masks, registration or gate.
Allocator, logging, digest and deeper tree helpers remain outside this trace.
Next resolve the source of the query at vote record +40 hex.

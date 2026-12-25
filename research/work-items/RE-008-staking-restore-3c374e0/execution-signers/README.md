# RE-008 #3928 · Execution signer payload from staking history

Linux x86-64 #115 staking, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c4f82de698d7e9a8aaf17444c6727d842cca1986. Independent MIT Rust
in src/node115-staking/src/snapshot/membership.rs and tests/execution_signers.rs.
The staking crate previously retained only the weight inputs (before.log).
This connects its existing ranking, delegation eligibility and signer projection
to the independent member lane of one execution payload.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
(59807616e), existing Cargo.lock. Use make fde-index if needed.

```sh
r=research/work-items/RE-008-staking-restore-3c374e0/execution-signers
python3 "$r/check.py" | diff - "$r/static.log"
python3 -B research/work-items/RE-012-node115-gossip-stake-projection/verify.py
bash "$r/replay.sh"
```

## Evidence

static.log records five full linear FDE decodes by digest with selected
original bytes and all calls. ELF VAs map to file offset VA minus 4096.
0x4dff9a1 forwards the payload and chain to 0x4224b30 via RELATIVE
slot 0x64e8d08. Calls at 0x4dffa2e and 0x4dffa3b collect the map.
0x4dffa40 instead starts with payload+0x30, passing the original context
through 0x4dffa8e to 0x451f060. Lookup at context+0xd0 uses value+0x3c
on hit and the original address on miss. See RE-008-i3926-consensus-rebuild-signer-lookup
for traversal and sorting. The result at +0x20 follows the 32-byte map.
The two projections can disagree on membership.

tests.log records four tests and 332 full logical payload comparisons
per profile, 4,752 weights and 1,892 member keys. input.py only serializes
the existing target interpreter cases and observed group keys. Replayed
that packet including ten mutations, plus seven local byte mutations.
The invalid tag control stays in the interpreter. Rust requires a valid
preselected chain group. Fixtures inherit that packet's synthetic maps,
allocator boundaries and limited tree shapes. No captured execution,
compiled comparison, masks, registration or gate change. Native layouts,
allocation failures and downstream publication remain open. Next connect
capture and reverse traversal, including omission before projection.

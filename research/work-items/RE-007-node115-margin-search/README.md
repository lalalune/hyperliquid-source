# RE-007 · Custom margin table search at 0x4556c50

Issue #3916, risk, source baseline `7c6caddd5a9edc88cdeaf5216160255e4b387b51`.
Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

The flat path of the [margin resolver](../RE-007-node115-margin-resolver/)
calls this helper at linked VA `0x3c4322c` (E8 1F 3A 91 00). The caller
tests AL bit zero and checks RDX against the length at store +72. The
callee spans the complete FDE `0x4556c50..0x4556d6b`, file offset
`0x4555c50`. It reads length at +24, capacity at +0, head at +16 and
allocation pointer at +8. For a wrapped ring the unsigned dword comparison
at `0x4556c84` selects the slice. Equality jumps to `0x4556d55` with
the length of the first slice in RDX. The loop at `0x4556cb0` addresses
entries with stride 9 × 8 bytes and adds the first length at `0x4556cea`.
The other loop at `0x4556d20` searches the first slice. Neither calls out.

## Interpretation and limits

These operations agree with the resolver's sorted deque of u32 IDs and
64-byte stored tables. The probe takes the address of the Rust alloc
search specialized with that row and a closure borrowing the ID. This
isolates the callee from the wrapper. The previous packet's 285-byte
wrapper and mismatch remain recorded. The independently built search
matches all 283 bytes twice. No masks, data references, or body
relocations are needed. Both compiler symbol and source FDE cover the
entire section. The verifier checks the resolver call and the prior
packet's target hash.

This is one `rust-alloc` dependency window (sysroot MIT OR Apache-2.0).
It gives no first-party risk or closure FDE credit. Names and uniqueness
of the stored keys are inferred. Duplicate policy, full unwind metadata
identity, original compiler configuration and whole-ELF identity remain
open. Next resolve the range iterator used at `0x38b54dd`.

## Registry validation blocker

Testing the new search against the staged risk placements failed at
`test_registry_or_staged_delta_passes_byte_progress`. The unmodified base
registry reproduced the failure. The generated digest covered a local
comparison with Python 3.12.3, while the path read by the catalogue
contains the committed 3.14.10 capture. Comparing the complete decoded
objects isolated that single version field. The staged test now uses
the committed manifest digest for that path and checks all other rebuilt
fields for equality, including architecture, Capstone, witness sets and
all 402 records. The committed placement evidence is unchanged.

## Evidence

Change types: non-ui

Test results: [Offline log](offline.log) on Linux x86-64 with Python 3.12.3,
GNU binutils 2.42 and rustc 1.95.0 (LLVM 22.1.2). Run from the repository root.

Proof of change: [Comparison](records.json) includes the old wrapper digest,
the exact build command, both body hashes and raw differences. The new
clearinghouse test checks empty storage, every split of six unique entries,
high-bit ID ordering, exact hits and insertion positions.

Runtime logs: [Offline replay](offline.log) includes rejection of a shortened
source, changed wrap branch, changed return and redirected caller. Only
the Rust reconstruction and offline analysis tools run.

```sh
D=research/work-items/RE-007-node115-margin-search
objdump -d -Mintel --start-address=0x4556c50 --stop-address=0x4556d6b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3c43220 --stop-address=0x3c43246 artifacts/node/115/hl-node
python3 "$D/verify.py"
make fde-index
python3 -m unittest tests.test_risk_closure_115 tests.test_clearinghouse_margin_user_state_115 tests.test_risk_i3916_relocations_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/clearinghouse/Cargo.toml
(cd "$D" && sha256sum -c MANIFEST.sha256)
```

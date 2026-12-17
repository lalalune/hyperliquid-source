# User abstraction selector and adjacent chain

Test results: 16 tests per profile. 320/320 interpreted outputs for
userSetAbstraction across array/map, four chains and all five selectors
matched both lengths. 1280/1280 malformed records rejected.
At base make verify reported a digest mismatch for
src/node115-risk-candidate-scan/lib.rs and make catalogue-check stale README.md.

Slot 77 (word 0xd3) calls [0x240dec0,0x240e2c2) at 0x2bcbf2d.
After the 8-byte word, chain ID starts at 0, nonce at 32, user at 40.
The formatter at 0x240e0d9 uses the same 0x64e4d08 slot as
builder-fee-address. Chain is byte 61. A dword load at 0x240e0f4
reads bytes 60..63, but the call at 0x240e10a consumes only byte 60
for dispatch (movzx at 0x24596e7). The five in-FDE rel32 targets
at 0x5ed130 write a1 followed by e/i/z/u/p respectively. Table order
differs from code order. The next entry leaves [0x24596c0,0x2459998).
70 is the semantic input length including the word, not the native
load extent. Next verify the adjacent enabled actions at 0x240d140.


RE-005 #3912, action-wire. Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base 41cffe66c5f4f961f9d4c6a67fe1b208cebc6565. Independent MIT Rust in
src/node115-signed-action-four-field/src/string_record.rs with unchanged component Cargo.lock.

## Reproduce from repository root

```sh
p=research/work-items/RE-005-node115-delayed-action-wire/user-abstraction-selector
python3 "$p/compare.py" | diff - "$p/offline.log"
for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Runtime logs: offline.log records tool versions, ELF VA (code file offset
VA minus 4096), FDE bounds, dispatcher prefix, selected arms, full body
and helper bytes, synthetic examples and newline-joined result hashes.
Uses adjacent builder-fee-address and usd-send-withdraw drivers and
string-record-bodies/probe.rs (rustc -O --edition=2021). RE-015 Python
static x86 interpreter receives dispatcher literals, deterministic state
and successful writes. Allocation and copies modeled. No captured execution.

Proof of change: before.log retains first mismatch running the same probe
against base Rust. Each successful interpreter case checks two Rust lengths,
70 and 72, plus four adapter negatives (69 bytes, invalid chain, invalid
field selector and high action bit). Invalid native memory behavior is
unclaimed. tests.log retains both Cargo profiles. No compiled comparison,
masks, full call closure, signing, registration or gate claim.

# RE-004 #3908 · Perpetual order band placement on #115

Worker part-assets-11, Linux x86-64, tested base
`572e03b117fd1e41787b7f2e5fb08e672868310d`. Static input
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Coordinator candidate **node115-fp-w7-risk-4488300** in fp-risk.json.
Upgrade the existing risk row in place if accepted. Its registered object
matches 195/227 bytes. The new connected build has the same unlinked SHA-256
and predicts all 32 remaining bytes across eight ELF fields, giving 227/227
under the placement calculation. New extent zero. No registry or gate edits.

## Evidence

Change types: non-ui

Proof of change: This packet adds gate.rs and helper.rs as an offline Rust
driver, verify.py for recompilation and field comparison, offline.log and
a packet-relative manifest. The assigned dependency-free no_std lib.rs
models band_admits, band_outcome, perp_outcome, spot_outcome, cap_outcome
and status/panic projections. Its exemption input is an abstract low byte.
The driver connects the actual band_admits and payload scale to an
out-of-line lookup using node115-spot-price-band's eight EXEMPT_KEYS.
It reuses only the project Rust L1Err layout declaration from
RE-007-node115-risk-exchange-vaults-logic-byte-matches/main.rs to model
the return niche. No stub implementation or Cargo changes. The two
unused arguments model register positions. These types and names are
inferences. The surrounding error variants and original source ABI remain
unproved.

Observed in .eh_frame and decoded .text at ELF VAs, the call at 0x517bf0e
in 0x517b760 uses RELATIVE slot 0x64e6a88. At 0x4488300..0x44883e3,
the result pointer is saved, RCX becomes the helper argument, and a
nonzero AL branches to the 0x1a2 store. Otherwise the two converted
unsigned inputs are divided. The strict absolute comparison and inclusive
positive reciprocal comparison lead to that same store or status 0x63
and scaled distance at +8. For reference 2 and distance 0.5 the lower
endpoint 1 fails and the upper endpoint 4 passes. The replay decodes
each complete FDE and checks local direct jump destinations. It does
not establish full caller semantics or unwind equivalence.

Placement evidence comes from outside the gate. The peer spot FDE
0x3c0f840 supplies unique RIP destinations by scalar memory operation
for -1, 1 and 100, including two agreeing addsd sites. Each value is
checked against the compiled constant. Vector constants use unique
16-byte aligned .rodata matches. Unaligned search alone was ambiguous
for a helper constant. The helper symbol is bound via the unique
R_X86_64_RELATIVE slot for the independently registered 0x421a520
(node115-fp-w8-l1-shared-421a520). Its own compiled 347 bytes including
16 PC32 fields agree, corroborating the existing helper credit. The
verifier derives all PC32 and GOTPCREL words as destination + addend
minus field VA before comparing the gate. It compares every byte without
masking, writing code or reading destinations from gate operands.
This is a placement proof at known FDE starts, not a standalone link.

Negative results: An initial adapter mapping perp_outcome directly and
a combined short-circuit condition both produced a 227-byte function
with an early distance reload before the AL test. Separate early return
preserves the native scheduling. The verifier rejects a one-bit corruption
of each of 24 predicted fields separately and a wrong address containing
the same 100.0. The driver checks all eight exemptions, 160 one-bit key
misses with zero reference and refusal payload, and four price boundaries.
Only the rebuilt Rust driver and crate tests run. Spot tree/map inputs
remain abstract here. No captured execution, whole-node or behavior
coverage claim.

Test results: Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, rustc
1.95.0. From repository root, doctor passed. The independent make verify
failure was `verify_packets: Packet file digest mismatch: src/node115-agent-erase-state/nonce.rs`.
Both Rust profiles passed 6/6. Replay and checksum checks passed.

```sh
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-order-band-gates/Cargo.toml
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-order-band-gates/Cargo.toml --release
p=research/work-items/RE-004-node115-part-assets-11-proof
rustfmt +1.95.0 --edition 2024 --check "$p"/*.rs
python3 "$p/verify.py" >work/replay11.log
cmp "$p/offline.log" work/replay11.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

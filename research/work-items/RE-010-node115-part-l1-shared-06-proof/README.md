# RE-010 #3914 • l1-shared • Hyperliquidity band lazy access

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b7afab26968638c5f50e58fd5f8796fe725a398a plus the accompanying
src/l1-shared/src/hyperliquidity.rs and tests/band_force_115.rs changes.

The earlier exchange-hyperliquidity-seed-115 and RE-010-node115-l1-shared-behavior-emulation
packets cover band results and a cold Once path. The integrated helper only returned
a Boolean. The new force-aware entry points let the seed caller supply the shared
lazy access. Existing pure APIs use a no-op. No new dependencies. The crate's
agent erase and date path dependencies are independent of this std-only unit,
as are chain_ext, decimal_scaler, nonce_set, state_guards and utils.

## Observations

The FDE at 0x121e084 covers 0x38bc000..0x38bca91. After 0x38bc873 calls
0x434f660, a tag other than 1 skips the call at 0x38bc886. A false result
also reaches 0x38bc893, before the length and HYPE comparison at 0x38bc8b4
and 0x38bc8bf. Thus missing and out-of-band values differ even for HYPE.

FDE 0xe332dc covers 0x38bcaa0..0x38bcb74. The first multiply on each
bound saturates on overflow, then the checked multiplication by 100 fails.
The two overflow exits bypass the state read. Both inclusive comparisons
feed AL before the load at 0x38bcaf2. A zero state returns immediately.
Otherwise EBX preserves the result across the indirect call at 0x38bcb36.
The initial word is 3 at 0x64f01d8, 24 bytes past 0x64f01c0.
offline.log includes the actual RELATIVE targets, Once source location,
raw bodies, caller excerpt and full paired helper disassembly.

## Inference and limits

The access fits Rust LazyLock::force. band.rs instantiates the real Rust
helper with a 24-byte payload witness. Its contents and the initializer at
0x1568de0 remain unresolved. The callback models access on every completed
comparison. LazyLock handles one-time initialization. No captured code ran.

All 54 instructions pair bijectively by reachable control flow. Compare
ordinary bytes exactly, seven conditional branches by condition and both
successors, and six RIP operands by opcode and checked reference positions
with four-byte displacements excluded. Relocation types and addends are
checked separately. Vtable contents, initializer and linked helper identity
remain outside this comparison. The optimized object is 188 bytes against
212 target bytes. Cold blocks move and six branches change width. No
registerable byte identity, caller-wide match, or gate change is claimed.

## Evidence

Change types: non-ui

Test results: Linux AMD64, rustc 1.95.0. make doctor and make verify passed
on base. Run from repository root with Python 3, Capstone and pyelftools.

```sh
p=research/work-items/RE-010-node115-part-l1-shared-06-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" > work/band06.log
diff -u "$p/offline.log" work/band06.log
CARGO_TARGET_DIR=$PWD/work/06/target cargo +1.95.0 test --offline --locked -j2 --manifest-path src/l1-shared/Cargo.toml
```

Proof of change: Two new tests exercise both overflow stages, equality,
one-unit misses, repeated force versus single initialization and six seed
cases. The verifier rejects an inverted cold branch, exclusive lower
comparison and redirected cold edge in memory after digest validation.

Runtime logs: RE-010 #115 offline.log and tests.log (compact cargo excerpts,
35 passed). Full integration and registry review remain with the coordinator.

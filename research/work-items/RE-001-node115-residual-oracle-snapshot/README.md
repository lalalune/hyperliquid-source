# RE-001 #3929 · Oracle snapshot pxs2 writers

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
`artifacts/node/115/hl-node`. Base 1d7bf13cce. Can the single-field
snapshot inferred in the [RE-008 decoder harness](../RE-008-alt-pair-contexts/harness/l/src/pairs.rs)
explain both unassigned S3 records?

## Evidence

ELF VAs, exclusive ends, code file offsets VA − 0x1000. The rmp-serde
sequence at 0x2239340 calls 0x227d9f0 on two paths. The corresponding
second pair is 0x4163570 → 0x41ac6a0. Each nested writer selects 0x81 or
0x91 from mode byte +27, emits the little-endian immediate 0x32737870
(`pxs2`) in named mode and passes the field at +0 to a sequence encoder.

| Nested call | Writer FDE | Sequence | Raw equal | Outside RELA |
|---|---|---|---:|---:|
| 0x227dcca | 0x2d181b0–0x2d182f8 | 0x221d590 | 312/328 | 312/312 |
| 0x41ac97a | 0x38b8760–0x38b88a8 | 0x4173390 | 316/328 | 312/312 |

The larger ABCI oracle parents at 0x2d18590 and 0x38b8ee0 write the
same key, call the same two sequence encoders at 0x2d18626 and 0x38b8f74,
then call the [shared duration guard](../RE-001-node115-residual-guard-owned/README.md).
This shared field and the guard's ABCI map path support allocation. The
helper loads 96 and the 13-byte name `OracleKindMap` at 0x5ead22 or
0x7bd527. The Rust model of three 32-byte prices uses the
[oracle decoder](../RE-008-alt-pair-contexts/harness/l/src/oracle_hip3.rs)
as a lead. The inner scalar types, exact source names and defining module
remain inferred.

## Implementation and comparison

[oracle.rs](oracle.rs) derives Serialize for the snapshot and roots
serialization into an owned vector. Two clean builds reproduce one
[328-byte STT_FUNC](bodies.bin) at two distinct target placements.
[comparison.json](comparison.json) retains the raw differences, helper
hashes, edge bytes and FDEs. Both bodies qualify, neither is raw equal.
628/656 raw bytes agree and 624/624 agree outside four PLT32 displacements
per body (four bytes each, addend −4). All eight destinations are checked.
Swapped call lists, one-byte shifts and truncation and a low-bit flip at
every individual byte must fail. CFI compared after the 12-byte FDE
prefix, no LSDA. Replay tolerates symbol suffix and CIE distance changes.

The 142-byte growth helper agrees outside relocations. The sequence is
1162 vs 922 bytes. No helper or inner record credit. Next compare the
OracleKindMap newtype call boundaries. Downstream references, vtables,
complete unwind, original flags and whole-ELF identity remain open.
No gate change or execution claim.

## Replay

Repository root on Linux x86-64, Rust/Cargo 1.95.0 (59807616e,
LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
Stock offline RE-006 orderbook-twap-writers lock, opt-level 3,
checked overflow, ThinLTO and 16 codegen units.

```sh
p=research/work-items/RE-001-node115-residual-oracle-snapshot
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/i15g work/i15h; do
    bash "$p/build.sh" "$d"
    python3 "$p/check.py" "$d"
done
# Registration after review
python3 "$p/check.py" work/i15g --register
make catalogue
make verify catalogue-check
```

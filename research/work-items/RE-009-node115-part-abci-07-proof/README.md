# RE-009 #3923 · ABCI history publication, part-abci-07

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed base `d31950852d7f73c5c27495bf42a3a5646caaed54`. Non-UI, static only.

## Proof of change

The [prior logical retention proof](../RE-017-node115-raw-history-retention/README.md)
established the surviving set. Neither wrapper start was registered in the base
byte catalogue. The new Rust probe produces one compiler body matching both
complete unwind ranges after binding call displacements. These are two ABCI
candidates for coordinator review, with one shared implementation.

| #115 range, end exclusive | caller sites | insert | reverse step | split |
|---|---|---|---|---|
| 0x5a03fa0..0x5a046ec | 0x5a07fe5, 0x5a08845 | 0x4dd45c0 | 0x4e2a530 | 0x4de5ad0 |
| 0x5a046f0..0x5a04e3c | 0x5a08267, 0x5a08ac7 | 0x4dce8b0 | 0x4e2a4e0 | 0x4de4a60 |

Each .eh_frame extent decodes through the unwind tail, with 437 instructions
and 98 internal jumps landing on instruction starts. Each has 1,650/1,868
raw bytes equal to the relocatable section and 1,648/1,648 outside relocations.
The only exclusions are 54 PLT32 and one GOTPCREL four-byte fields per copy.
The verifier binds each field to its instruction, object symbol role and
decoded destination. The indirect deallocation slot has a RELATIVE relocation
to 0x635de30. Flipping bit zero of the count threshold or insert displacement
in each extracted body fails the corresponding comparison even with the
original ELF digest check already satisfied.

The insert precedes the unsigned comparison against 51. Seven inlined reverse
steps (tree arm calls 0x514dc20) precede 43 iterator calls. The returned key
is copied before splitting and replacing the old owner. Raw and mixed names
follow the caller evidence. The shared 32-byte value layout does not establish
the original Rust types. Keeping the iterator temporary alive across the
split in an earlier if-let build left eight non-relocation differences
(stack size and slot displacements). Default ThinLTO also produced a 0xf0b
byte body in the exploratory build. The import limit in the log is a
reproduction setting, without a claim about historical flags.

## Dependencies and limits

The assigned crate has one std-only lib.rs. History::publish delegates to
publish_into over BTreeMap and exposes replacement and removed rows.
prune_through and scan model separate watermark and reference operations.
Only publication is compared here. The packet uses the repository's
node115-base/src/l1_map.rs, adds reverse iteration and split semantics
following the [split evidence](../RE-009-node115-abci-history-split-off/README.md),
and includes its MIT allocator adapter for object emission. Tests use the
system allocator. A separate test compares the resulting ordered rows to
the assigned crate across 55 ring/tree cases including wrapped storage,
49/50/51 rows, duplicate replacement, low insertion and unsigned extremes.
Synthetic tree inputs include sizes outside normal promotion history.

The mapping covers caller bytes only. Callee bodies (especially the distinct
mixed split), allocator implementation, data, LSDA contents, digest provenance,
checkpoint replay and whole-ELF identity remain outside this proof.
No target execution, gate or registry changes.

## Test results and runtime logs

Run from the repository root on Linux AMD64. Both make checks passed.
Cargo passed five tests. The packet runs eight tests including those five.
[Offline output](offline.log) retains compiler options, object bytes, raw
differences, xrefs, bindings and four negative controls.

```sh
make doctor
make verify
cargo +1.95.0 test --offline --locked --release -j 2 --target-dir work/cargo07 --manifest-path src/node115-raw-history-retention/Cargo.toml
p=research/work-items/RE-009-node115-part-abci-07-proof
python3 -B "$p/verify.py" >work/replay07.log
cmp "$p/offline.log" work/replay07.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

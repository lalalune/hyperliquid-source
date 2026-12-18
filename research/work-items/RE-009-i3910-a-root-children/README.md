# RE-009 / #3910 — storage snapshot child construction

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `9d4b095ba2`. Static analysis and independent compilation only.

## Evidence

Change types: non-ui

Proof of change: The real storage `SnapshotRoot::children::<N>()` now
allocates N absent child slots. The storage dispatch tables for slots 2
and 0 select the two-child constructor at 0x26e5530 and sixteen-child
constructor at 0x3d29f50. The verifier checks those +32 relocations.
The target allocates 48/384 bytes, initializes the Option niche at each
24-byte stride, and returns equal Vec length and capacity (2/16).
The other bytes of absent children are unspecified.

The independently linked Rust constructors have complete STT_FUNC/FDE
lengths 77 and 163, equal to the respective target FDEs. All 224 bytes
outside the four linker fields agree; 224/240 bytes are raw equal.
Every differing operand is preserved in `rebuilt.hex`. No placement,
operand substitution, padding or truncation occurs. Both constructors
resolve their allocator call to `_rjem_malloc` and failure call to
`alloc::raw_vec::handle_error`. The target GOT slots 0x64df480 and
0x64df498 resolve to 0x6355830 and 0x141e264, respectively. The linked
source relocation symbols and GOT pointees are checked independently.
These target destinations were established by the allocator boundary and
RE-002-node115-elf-root-constructors packets. No literal references occur.

These two extents are already registered in `fp-abci.json`; this packet
adds **zero windows or byte credit**, and does not change that shard.
The earlier packet used System and placed allocator operands. This
comparison instead compiles the real storage type with global
`tikv-jemallocator = 0.6.0`. It does not repair or adopt the older
packet's placement credit. Ownership of the generic constructors is
shared with the storage root inputs; no whole-component claim follows.

Test results: `cargo +1.95.0 test --offline --locked --manifest-path
src/node115-db/Cargo.toml -j4`: 159 passed, zero failed. Four Python
tests pass, including corruption of every target instruction/operand
byte, both GOT destinations, source bytes and truncated source extents.
The Rust controls cover zero, one, two and sixteen slots and independent
mutation of one slot. `byte_window_overlaps.py` exits zero with no output.

Runtime logs: `offline.log` contains offline compilation, comparison and
unit-test output. No captured executable or probe main was executed.
The repository-wide `make verify` fails on the pre-existing digest
mismatch for `../../../src/net-utils/src/channel.rs`; the same failure
was observed before this change. Artifact hashes/signatures and imported
reference checks passed. Full-suite execution and catalogue outcomes are recorded in
`validation.log`. This is not a full-suite success claim.

## Reproduce

From the repository root, using rustc 1.95.0 (59807616e):

```sh
export CARGO_HOME=$PWD/work/storage-a/empty
p=research/work-items/RE-009-i3910-a-root-children
python3 -B "$p/verify.py" --build
python3 -B -m unittest discover -s tests -p test_storage_a_root_children_115.py -v
cargo +1.95.0 test --offline --locked --manifest-path src/node115-db/Cargo.toml -j4
python3 tools/byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The probe uses edition 2021, opt-level 3, ThinLTO, checked overflow,
16 codegen units and jemalloc 0.6.0. All six dependency packages are
path patched with no registry URLs in Cargo.lock, following RR-03
(#11387). It reuses the ELF/FDE reader from the snapshot-vector packet.
`--generate --build` refreshes the packet's unmodified linked excerpts;
ordinary `--build` checks a fresh link and the saved evidence separately.

Unknowns: source type names of the dispatched fields, whole visitor/data
closure, complete storage denominator and ELF equivalence remain open.
This source API establishes allocation semantics only, not the meaning
of either group. Storage identity stays false.

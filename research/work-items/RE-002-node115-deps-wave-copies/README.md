# RE-002 #3929 · Repeated Rust dependency bodies in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `49b0cdedb29d399e84b3b7ed8f6bf34f787238d5`. Can compiler output from
other components and address bands reproduce complete unregistered FDEs?
Foundation is the research allocation. All credit goes to dependencies.

## Evidence

Starting from the pinned base registry, follow prior candidates back to
unlinked rustc 1.95.0 archives. Use dependency rows with complete .text FDEs,
record-specific relocation lists, at least 96 literal instruction bytes
and at most 25% relocation bytes. Require four compiler zeroes per PC32,
PLT32 or GOTPCREL field. No TLS or instruction relaxations. The probe
checks original source digests and offsets. `selection.json` pins the inputs
and links each witness to its original packet, build details and license
context. Actual type arguments, selected crate versions and original
build graph remain inferences.

The search compared 6,094 distinct (body, ordered relocation shape) pairs
with same-size uncovered .eh_frame extents. It ignored all relocation
contents during selection. Of 1,239 hits, five lacked a unique shape or
dependency attribution. The closest registered copy by ELF VA, breaking
ties by lower VA, supplies the predictions. All 475 witnesses are disjoint
from the 1,234 candidates. Freeze destinations before comparing any
candidate operands. Decode S at witness field P as signed disp32 + P − A.
Write S + A − P at the candidate field in the compiler image. Only matching
predictions survive. Remaining fields retain compiler zeroes. Require at
least one confirmed destination per body. Check GOT slot relocations, direct
call boundaries and direct PC32 Rust Location paths. Thirteen candidates
(8,486 bytes) had no confirmed destination and remain excluded.

| Dependency | FDEs | Extent | Equal before | Equal after | Exact bodies | Placed | Open |
|---|---:|---:|---:|---:|---:|---:|---:|
| vendored-crates | 369 | 226,872 | 210,893 | 220,431 | 18 | 2,479 | 1,839 |
| rust-alloc | 332 | 175,420 | 162,849 | 171,237 | 41 | 2,256 | 1,129 |
| rust-core | 520 | 140,406 | 129,241 | 137,053 | 30 | 2,011 | 953 |
| Total | 1,221 | 542,698 | 502,983 | 528,721 | 89 | 6,746 | 3,921 |

On rebase, upstream 788749920 already registered 0x42328a0..0x4232a31
with a fully placed rust-core body. Keep that stronger bridge result.
The table and replay retain this 401-byte trial (397 equal) for the frozen
base. A second upstream bridge match at 0x44e1830..0x44e19c1
also supersedes a 397/401 trial at c815df19e. That leaves 1,219 intervals and 541,896 bytes before the census
cross-check below.

The 89 raw-equal extents cover 35,258 bytes. The other 1,132 bodies
differ in 13,977 bytes, all within remaining four-byte fields.
`comparison.json` includes target hashes, pre/post difference offsets,
trial hashes, observed destinations, accepted offsets, residual masks
and excluded trials. `placed.bin` contains compiler output with the
confirmed predictions applied. Each accepted field fails a +8 control.
Each registered body fails with a flipped placed bit under its residual mask.
Tests also reject overlap, truncation, extent drift and opcode corruption.

### Chrono 0.4.38

The [daily liner](../RE-001-node115-foundation-daily-liner/) compiler
record at 0x150e1d0 predicts 99 of 271 references in each 14,641-byte
DelayedFormat copy at 0x17514e0, 0x2e41fb0, 0x41cae90, 0x473c830 and
0x4ee55d0. At 0x17514e0 equality rises from 13,559 to 13,953 bytes.
All five still need 106 PLT32 and 66 PC32 bindings each. An independent
minimal ThinLTO build using vendored Chrono (MIT OR Apache-2.0) with the
default allocator produces 14,631 bytes. That shorter body receives no
credit. The original packet used a different caller and jemalloc. The
cause of the size difference is unresolved.

## Registry cross-check against the restored #3929 censuses

The registry at e3a90383a lacked these complete dependency comparisons.
Replay each original census and its negative controls on #115. Pin the
source archives and the original relocation records in the registry.
The five Chrono visitors retain the census IDs, both earlier candidates
and the final unmasked match. Two additional peer trials at 0x24f2b90
and 0x4f8a420 coincide with the sort census. Register the original compiler
candidates consistently across that census. Keep the two stronger partial
placements in comparison.json only (36 additional equal positions excluded).
Upstream 536c26091 also registered the shared capture destructor at
0x2ee3f20. Leave its existing candidate intact and exclude the 188/192
peer trial from credit. The other 1,211 peer rows add 465,868 bytes. All counts below exclude
duplicate credit and use the registered candidates.

| Existing packet | FDEs | Extent | Equal |
|---|---:|---:|---:|
| [Chrono with final placements](../RE-002-i3929-chrono-delayedformat-census/) | 5 | 73,205 | 73,205 |
| [Sort and VecDeque](../RE-002-i3929-sysroot-sort-vdq-census/) | 68 | 56,786 | 54,857 |
| [BTreeMap and FromIterator](../RE-002-i3929-sysroot-btree-fromiter-census/) | 23 | 7,350 | 6,627 |
| [HTTP and Tokio](../RE-002-i3929-http-h2-hyper-tls-census/) | 105 | 34,885 | 29,614 |
| [IDNA, ICU and smallvec](../RE-002-i3929-idna-icu-smallvec-impl-serde-census/) | 26 | 19,164 | 17,819 |
| [REVM, Alloy and ruint](../RE-002-i3929-revm-alloy-ruint-tls-census/) | 42 | 3,208 | 2,763 |
| [Serde sequences](../RE-002-i3929-serde-vec-seq-deserializer-census/) | 19 | 19,499 | 18,474 |

See offline.log for the exact tests and results. The six non-Chrono
censuses contain 140,892 bytes, including 2,631 also found by the peer
search. The independent census replay adds 138,261 disjoint bytes to the
combined comparison. The compiler builds, license evidence, original
masks, failed trials and source attribution remain in the linked packets.

Main refreshed five RE-009 input records after this selection (49acd2431).
Their pins in selection.json follow that refresh. The mangled symbols and
labels changed. All compiler bodies, offsets and relocation shapes used here
are identical, and replay reproduces comparison.json without changes.
Later lock refreshes rewrote three more pinned inputs: the archive-admission
rebuilt.hex and records.json (b2809dc3d) and the
rocksdb-checkpoint-properties records.json (4b57a642b8). Their pins follow
too. The 557-byte 0x26ce820 body at rebuilt.hex offset 3702 still hashes to
07da5877..., and admission record 6 and checkpoint-properties record 25 keep
start, end, source offset, body digest and relocations; only symbol strings
changed. placed.bin and comparison.json are unchanged.
89ad137d34 rewrote the checkpoint-properties records.json again
(a5450d53... to a74b0301...): codegen_units in all 28 records and
bindings in record 2. Record 25 (0x169a8a0..0x169a921, source offset
18816, body 3fa75d2d..., GOTPCREL fields at 32 and 115) differs only in
codegen_units, and its pin follows. da4b3c5f89 rewrote it once more
(a74b0301... to cd25dfb3...: codegen_units of records 1 and 2 only) and the
loaded-evm-tables records.json (3b4b0348... to 12ff3e6f...: symbol strings
only; record 0 keeps its relocations). Both pins follow, and placed.bin and
comparison.json are unchanged. Hosted CI checks out a single
commit, so every pin must match the tree. A commit that rewrites a
pinned input re-pins selection.json in the same change, as the
archive-admission README asks, and the test fails on any stale pin.
replay.py can still read an older pinned version from git history in a
full clone as a convenience; any other digest is rejected.

## Offline replay

From the repository root on Linux x86-64 with Python 3.12.3, Cargo and
rustc 1.95.0, GNU nm 2.42. No captured executable runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-deps-wave-copies
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py"
python3 -m unittest discover -s tests -p test_deps_wave_copies_115.py -v
bash "$p/chrono.sh"
make catalogue-check
```

The optional size control uses git archive of the base sources so changes
to path dependencies cannot silently change the locked build. To regenerate
the frozen selection and comparisons from the original base use

```sh
git show 49b0cdedb29d399e84b3b7ed8f6bf34f787238d5:research/byte-windows.json >work/copies-base.json
python3 "$p/replay.py" --discover work/copies-base.json
```

The comparison reuses prior compiled artifacts. No claim of fresh builds
for all inputs, source ownership from an address, semantic equivalence,
complete vtables, data, helpers, whole ELF identity or acceptance gates.
Next resolve the private jump tables and local formatting helpers of the
five Chrono copies independently.

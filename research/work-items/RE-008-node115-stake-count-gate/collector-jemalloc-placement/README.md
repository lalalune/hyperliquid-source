# RE-008 #3926 — Quorum key collector allocation and builder placement

Consensus on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 28a596374a651d568a3105e067f69af28be12082. Static source-build
comparison. Original workspace, allocator configuration and source
expressions remain inferred.

## Reproduce from repository root

```sh
bash research/work-items/RE-008-node115-stake-count-gate/collector-jemalloc-placement/run.sh
cargo test --locked --offline --manifest-path src/node115-stake-count-gate/Cargo.toml
```

Use the tool versions in result.log and cached crates for the existing
RE-002-node115-collections-monomorph-census/harness lockfile. Its
licenses.json records sysroot and allocator terms. This probe builds
only the locked allocator package and dependencies with Cargo. It links
the existing independent gate through rustc ThinLTO, without changing
the component dependency graph. Both probe builds use the same
allocator rlib. All probe crate objects compare equal between builds.
Only offline Rust tests execute. Generated objects and placed images
stay in work/ks/deps. result.log includes raw and placed hex, input and
output hashes, relocation records and controls. tests.log covers nine
passing tests.

## Evidence

The parent caller reaches 0x22bdfa0 from both inputs. See the sibling
collector-sort-edges packet for the branch and default allocator control.
The emitted gate references one BTreeSet collector twice. The collector
links directly to the long wrapper and bulk_push in this build. At
linked ELF VAs 0x22be3f5 and 0x22be369 the target uses a RELATIVE slot
and direct call respectively. Full FDEs and source sections agree in
extent. No bytes were truncated or masked.

| Linked interval | Raw equal | Placed equal | Four-byte fields |
| --- | ---: | ---: | ---: |
| 0x1cdcdb0..0x1cdd5f9 | 2021/2121 | 2121/2121 | 25 |
| 0x4f3cef0..0x4f3d036 | 296/326 | 326/326 | 8 |

The default allocator yielded 279 bytes for the long wrapper. The
jemalloc build retains sized deallocation on normal and unwind paths.
At 0x4f3cf19..0x4f3cf39 the requested scratch count is the larger
of ceil(n/2) and min(n,400000). Up to 204 entries use stack space.
0x4f3cf9f tests n below 65 before calling the mapped drift sort.

## Placement and limitations

Each field uses S - 4 - P. S is the symbol address for PC32, the
slot for GOTPCREL or the call entry for PLT32. Imports distinguish
GLOB_DAT and JUMP_SLOT. The drift entry 0x4f67a40 is taken from the
existing core mapping. Allocator and panic slots come from calls in
the adjacent FDE or collector, with checked RELATIVE destinations.
The probe does not establish those callees' entire bodies.

The older sysroot peer placement (record 120) matched 2097 bytes.
Its distant peer had different copies of two assertion messages and
four location records. Instead, use the next disjoint FDE
0x1cdd600..0x1cddeb5 as a pool of seven LEA references. Match each
compiler data object by contents, including location line, column,
path length and the separately relocated node.rs path. Each match is
unique within that pool. Peer selection followed inspection of the
target, so this is corroborated placement, not blind prediction.
Using another identical len > 0 message at 0x45bfba fails. Single-bit
changes in every displacement and each entry opcode also fail.

Controller candidate for node115-rsc-1cdcdb0 in dep-rust-alloc-01:
replace the partial placement with regenerated 1cdcdb0.placed at offset
zero, retaining prior evidence. This closes 24 differing bytes on an
existing dependency window. Keep node115-coll-w12-4f3cef0 as already
placed. No new denominator, first-party credit or gate requested.
Repository checks at the initial base failed on the evm-rpc handlers
digest and an unpinned comparison. The physical collector, full unwind
tables, higher-level transitions and ELF identity remain open. Next
compare the 0x238a120 iterator feeding the collector's tree arm.

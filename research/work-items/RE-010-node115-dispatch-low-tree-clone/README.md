# RE-010 · NetChildVaultPositions payload clone at 0x5133380

Issue #3924, action-dispatch. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2d65fbbc2e. Static ELF VAs. During the investigation, 166a594cb0
registered this lead in action-wire under `node115-xcopy-5133380`.
That packet reused the earlier trait body. This independent source link
checks the precise tree specializations, panic literals and unwind path.
Zero new registered bytes or gate changes.

## Observations

In the complete FDE [0x5133380, 0x5133464), the lengths at +16 and +40
independently select empty or populated output. With a nonzero length
the corresponding root at +0 or +24 must be nonnull. Both failure paths
use the same 24-byte panic Location. The populated paths pass root and
height to distinct clone helpers. The cleanup path at 0x5133449 drops
the first temporary and resumes unwinding. The inbound E8 reference at
0x51f6584 lies beyond this partition and its caller is excluded.

## Inference and comparison

[main.rs](main.rs) derives Clone on a pair of ordered sets with 20-byte
and u32 keys. Field names follow the MIT [payload model](../RE-010-i3912-action-traits-clone-debug/harness/action_traits_crate/src/payloads.rs).
The 20-byte address interpretation and action attribution remain inferred.
The first build reproduced 228 bytes but inlined dying_next into the
845-byte map destructor. Keeping the consuming iterator's next and drop
reachable, as in the RE-002 collection harness, yielded a 139-byte destructor.

## Evidence

Two independent builds produced identical functions and binding records.
One complete FDE, zero raw-identical functions, one relocation-qualified,
zero unmatched. 192/228 raw bytes and 192/192 outside nine four-byte
relocations agree. [rebuilt.hex](rebuilt.hex) contains the unchanged linked
symbol. [records.json](records.json) preserves raw bytes, differences and
destinations. The addend is -4 for each field.

| Offsets | Kind | Resolved node destination |
| --- | --- | --- |
| 42 | PLT32 | 0x521b4d0 clone_subtree, 968 bytes |
| 72 | PLT32 | 0x522b500 clone_subtree, 772 bytes |
| 176, 189 | PC32 | 0x64a3eb8, alloc/src/collections/btree/map.rs line 306 column 46 |
| 182, 195 | GOTPCREL | 0x64df830 → 0x1680c10 unwrap_failed |
| 210 | PLT32 | 0x51c82d0 map drop, 139 bytes |
| 218 | PLT32 | 0x63f0a50 → _Unwind_Resume JUMP_SLOT |
| 224 | GOTPCREL | 0x64df4c0 → 0x1680cab panic_in_cleanup |

The verifier checks both opcodes and destinations against the emitted
relocations. Both Location checks resolve the RELATIVE filename pointer
and compare the full rustc path, byte length, line and column. The panic
symbols come from the [sysroot link](../RE-002-node115-sysroot-call-link/linked-comparison.json).
The three linked map helpers match the destination-specific
[RE-002 compiler sections](../RE-002-node115-collections-monomorph-census/census.json)
on all non-relocation bytes and relocation positions and kinds. For those
helper signatures only, section references include a section offset in the
linked addend. The verifier checks the section and bounds and records
these addends. Transitive helper relocations, unwind tables, original
types and the enclosing handler remain open. No helper credit. Next
check the asset set traversal in the admission selector at 0x25e3c50.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, GNU objdump 2.42 for
inspection. rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level
3, thin LTO, 16 CGUs, checked overflow, --emit-relocs, vendored
tikv-jemallocator 0.6.0 (two cfg warnings). Only the Rust unit tests
execute. The [offline log](offline.log) covers clean builds, mutations
on each side and tests for corrupt locations and swapped specializations.

~~~sh
p=research/work-items/RE-010-node115-dispatch-low-tree-clone
python3 -B "$p/verify.py" --rebuild
CARGO_HOME=$(mktemp -d) CARGO_TARGET_DIR="$PWD/work/spot-build" cargo test --offline --locked --manifest-path "$p/Cargo.toml"
python3 -B -m unittest -v tests.test_dispatch_low_tree_clone_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

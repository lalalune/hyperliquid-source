# RE-009 #3910 • Core directory ownership before database open

Storage, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base a3b36188d87ce1d2586de20425b261b58850664f. ELF virtual addresses.
Static analysis and offline Rust tests only.

## Observations

The [hub root reconstruction](../RE-015-node115-db-hub-dir/README.md)
left the closure inside the vector collector unidentified. At 0x57c44ee
the caller sets an array iterator range of 0..2 and stores 00 01. Its
call at 0x57c451b reaches 0x5168300, which calls 0x5b80150 at +0x13.

At 0x5b80220 each byte is read into a stack slot. The formatter at
0x543c610 reads a String at +8/+16. Slot 0x64e2078 selects 0x1696db0.
That formatter reads the tag and selects Exchange, Rpc or EvmState.
The five bytes at 0x43aa84 encode two arguments separated by a slash.
The output of format_inner at 0x5b80260 goes through slot 0x64e20c0
to the [directory constructor](../RE-009-node115-owned-dir-lifetime/README.md)
at 0x16961b0. Each 16-byte row stores the input tag at +0 and the
returned pointer at +8. Both cleanup functions, 0x5b0fc60 and 0x51b4900,
call through 0x64e2100 to 0x1697d00, the directory Arc release. The
database handle uses a different slot, 0x64e20f0.

The inferred type is BTreeMap<RocksDbShard, Arc<OwnedDbDir>>.
[Production code](../../../src/node115-db/src/owned_db_home/core_directories.rs)
takes the rendered root. It preserves empty roots and doubled separators.
It acquires process-local names only. A second-acquisition panic releases
the first name. Original source spelling and concurrent execution remain
unknown.

## Comparison

| FDE | Bytes | Raw equal | Linker fields |
| --- | ---: | ---: | ---: |
| 0x5b80150..0x5b802e0 | 400 | 368 | 11 |
| 0x5168300..0x5168472 | 370 | 325 | 12 |

Two rust-alloc dependency windows. Both differ only in four-byte
PC32, PLT32 and GOTPCREL fields from the linked Rust image, addend −4.
[records.json](records.json) preserves every raw difference, source symbol,
source and target operand and resolved destination. [rebuilt.hex](rebuilt.hex)
contains unmodified linked Rust bodies. No placement. The verifier checks
FDEs and FUNC sizes, both PLT imports, GOT referents, literal bytes,
the call between the two recorded functions and immediate helper shapes.
Helper checks exclude their own listed four-byte relocation fields.
They add no windows. Deeper callees, TLS, panic locations, exception
tables and whole-component data and vtable identity remain open.

The harness compiles the production module under edition 2021 with the
database shard type and a separate build of the same directory source
using the existing dir-lifetime registration harness. The production
registry uses std Mutex. The harness uses parking_lot 0.12.3. Initially
the combined database build differed inside OwnedDbDir::new. Separating
the registration as in the lifetime study resolves its instruction shape.
The default allocator build gave malloc/sdallocx sizes 178/152 versus
194/165. GCC 13 and stats + profiling reproduce the latter. With default
CGU partitioning the collector was folded into a 723-byte map function.
256 units for the harness separate both bodies. These are build choices.

## Census

On the base, the existing RE-001 disjoint algorithm via RE-009 residual.py
gave 60 upper candidates (42,624 bytes), ten uncovered (15,719 bytes).
The two newly classified dependency FDEs leave that first-party candidate
set. The [updated run](offline.log) lists all eight remaining uncovered
intervals. The 173 upper storage registrations include dependencies and
zero extent mismatches. Neither count establishes total_function_windows.
Next distinguish the recursive cleanup at 0x5b269c0 from its parent at
0x4e51090. No gate change.

## Evidence

Change types: non-ui

Proof of change: Two independent offline links match each other. Five
Python tests include all 1,540 single-byte mutations on both sides,
wrong Arc and constructor destinations, separator and extent controls.

Test results: [Offline log](offline.log) includes 152 passing database
tests. The full make test run encountered the unrelated ABCI wave 2
previous.json mismatch, also reproduced with the base registry.

Runtime logs: [Build hashes, tests and census](offline.log). Run at the
repository root with repository-vendored dependencies and pyelftools 0.33.

```sh
p=research/work-items/RE-009-i3910-b-hub-owners
export CARGO_HOME=$(mktemp -d "$PWD/work/empty.XXXXXXXX")
bash "$p/rebuild.sh" work/storage-b/rebuilt
bash "$p/rebuild.sh" work/storage-b/rebuilt-2
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-db/Cargo.toml --target-dir work/storage-b/tests
python3 -B -m unittest discover -s tests -p test_storage_b_hub_owners_115.py -v
python3 tools/byte_window_overlaps.py
make fde-index
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

# RE-009 #3910 • Two table prefix builders

Storage on Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6dff6b5625. Addresses below are linked ELF virtual addresses.
All inspection is static. Neither captured executable ran.

## Which bytes precede the key?

At 0x51eb25f and 0x51eb2a3 the same caller requests a height key and
its prefix. The pairs 0x51eb8e6/0x51eb941 and 0x51ebe86/0x51ebee1
do the same for 32-byte keys. At 0x57c4904 the height builder calls
0x57c4620 before byte swapping the height at 0x57c491c. The prefix
builder copies the bytes at offsets +8/+16, then concatenates this
vector with an empty vector. At 0x57c4882 the hash builder calls
0x57c4710. That callee copies two 16-byte halves from the argument
and joins the resulting vector to the prefix. Its caller appends an
empty segment. Both preserve the original order of all 32 bytes.

[TablePrefix](../../../src/node115-db/src/table_prefix.rs) models only
the dynamic bytes needed here. The exact owner type and original
method names remain unknown. Cloning the vector produced 240 bytes.
Using slice.to_vec() for that first stage produced 209 bytes and
extending a preallocated vector produced 197. A separate slice copy
for the hash path produced 345 bytes. These observations cannot
distinguish every possible source spelling or require UTF-8.

## Comparison

| Start | Bytes | Equal raw | Equal outside linker fields |
|---|---:|---:|---:|
| 0x57c4620 | 240 | 215 | 208/208 |
| 0x57c4710 | 345 | 299 | 285/285 |

The [key builder study](../RE-009-i3910-storage-key-builders-wave1/README.md)
registered the two callers. The [earlier probe](../RE-009-i3910-prefix-db-and-tar-complete/cgu16.rs)
used a stand-in for concatenation. Neither first stage was registered at
this base. The new harness uses the production module and a dynamic
slice concat to retain the generic instantiation. It compiles with
rustc 1.95.0, edition 2021, ThinLTO, opt-level 3, 16 harness codegen
units, checked overflow and tikv-jemallocator 0.6.0 with stats and
profiling. The linker emits relocations. No target data enters the build.

[Records](records.json) cover each four-byte PLT32 or GOTPCREL field,
including section-relative addends for the array destructor. They give
both operands, resolved bindings and raw difference positions. The
two allocator slots select _rjem_malloc and _rjem_sdallocx. The other
external calls select raw_vec::handle_error, memcpy and _Unwind_Resume.
Both arrays call the same concat at 0x5b3df10 and unwind through
0x57d8780. There are no direct data loads from static storage in either
registered body. The live comparison checks the CONCAT overflow
Location including its full file name, both helpers, both callers,
FDE lengths, CFI excluding zero padding and complete LSDA call-site
tables of the two first stages. Deeper allocator and reserve comparisons
exclude their own recorded linker fields. They earn no credit.

## Evidence

Change types: non-ui

Proof of change: The [shard](../../byte-windows/storage-b-table-prefix.json)
adds 585 first-party bytes from two independently linked functions.
No other body or twin is registered. No placement or raw equality claim.
The [census](census.py) combines mapped and disjoint upper candidates
and includes the newer function owner inventory when available. At this
base the first two lists leave 11 candidates (19,806 bytes) after the
change, with zero upper storage extent mismatches. Other callers,
unassigned functions, data, vtables and transitive helper identity are
open. The full storage denominator remains unknown. Next resolve
the buffered writer called by 0x4e51090 and 0x5b269c0.

Test results: Both release links have the same digest. The 158 database
tests and five Python tests passed, including changes to each source
and target byte, GOT, join binding, local relocation, extent and panic
location. The full repository suite was still running at packet creation.

Runtime logs: [Offline build and checks](offline.log). Run at repository
root with the vendored dependencies, gcc-13 and pyelftools 0.33.

```sh
p=research/work-items/RE-009-i3910-b-table-prefix
export CARGO_HOME=$(mktemp -d "$PWD/work/empty.XXXXXXXX")
bash "$p/rebuild.sh" work/storage-b/rebuilt
bash "$p/rebuild.sh" work/storage-b/rebuilt-2
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-db/Cargo.toml --target-dir work/storage-b/tests -j4
python3 -B -m unittest discover -s tests -p test_storage_b_table_prefix_115.py -v
python3 tools/byte_window_overlaps.py
make fde-index
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

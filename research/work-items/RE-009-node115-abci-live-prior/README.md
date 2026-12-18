# RE-009 #3923 · Prior votes in the live tracker

Component `abci`, reference checkout `e673a5a506`. Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. The [previous lookup model](../abci-tracker-lookup-watermark-115/README.md)
left the collector and searches at call boundaries. Can one Rust build
reproduce both live lookups and all their immediate Rust callees?

## Observations

All coordinates are link-time ELF VAs. The report Location at `0x643b2f0`
names `hash_signature_tracker.rs:107:28`. Both 1,260-byte recorder FDEs call
the lookup at +0x272. Negation overflow at +0x285 skips reporting for
0x8000000000000000. Otherwise +0x296 supplies the tag and +0x29b calls
through `0x64e4ea8`. The capacity is scaled by 32 before freeing storage.

| Recorder | Tag | Lookup FDE, end excluded | Collector |
|---|---:|---|---|
| 0x2760bc0 | 11 | 0x2baff80..0x2bb021a | 0x236ff70 |
| 0x27606d0 | 10 | 0x2bafce0..0x2baff7a | 0x236e750 |

Each 666-byte lookup searches the map at tracker +24 for an exact
u64 height. At +0x50 it calls tree search 0x1d65b20, or at +0x90
deque search 0x24c9200. An absent height, empty inner map or matching
singleton reaches the sentinel store at +0x1dd. For one entry the tree
compares 32 bytes through the memcmp slot 0x64dfb50 at +0x141.
The ring calls 0x24c6b60 at +0x1a7. For multiple entries +0xdc skips
membership testing. The iterator passed at +0x280 returns **all** keys,
including a matching key. A nonempty result thus signals at least one
different key under the unique-key invariant.

## Implementation and comparison

[probe.rs](probe.rs) uses the repository's L1Map, an opaque 64-byte vote
value and 40 bytes of other state after the inner map. Outer tree value,
outer ring row and inner ring row widths are 72, 80 and 96. Widths and the
accessed offsets are supported. Field names and unobserved value contents
are inferred. The allocator boundary comes from the program-label packet.
Only the independently authored tests run, using the system allocator.
The cdylib is a build probe with external allocator imports and is never
loaded. No Cargo dependencies are needed.

A direct map iterator trial emitted a 684-byte lookup. Wrapping the enum
inside the iterator constructor let the two paths share the final stores.
Mapping to references then copying the keys also recovered the collector's
0x98-byte frame instead of 0xb8. These are experimental compiler choices.
The target source expression and exact build flags remain unknown.

| FDE starts | Bytes each | Raw equal positions each | Equal outside RELA each |
|---|---:|---:|---:|
| 0x2baff80, 0x2bafce0 | 666 | 646 | 646/646 |
| 0x1d65b20 | 146 | 146 | 146/146 |
| 0x24c9200 | 311 | 311 | 311/311 |
| 0x24c6b60 | 509 | 489 | 489/489 |
| 0x236ff70, 0x236e750 | 840 | 810 | 808/808 |

The full compiler STT_FUNC sections are in [bodies.bin](bodies.bin).
[census.json](census.json) preserves raw differences, offsets, relocations,
native destinations, caller excerpts and unwind programs. Two clean builds
must agree including symbols. Across checkouts the replay permits renaming
compiler disambiguators in the JSON while retaining their equality classes.
No code bytes are changed. Only 4-byte PLT32 and GOTPCREL fields with
addend -4 are excluded. The checker follows the object symbols to the three
searches and collector, verifies the GLOB_DAT import, and checks all 31
native operands across seven FDEs. Both collectors call the same destinations.
CIE and CFA programs agree, including the collectors' LSDA cleanup at +802.
The personality is recorded separately as rust_eh_personality vs 0x5cad7b0.
There are no vtable loads in the lookup. Per-FDE opcode and range changes
fail. Changing any single displacement passes masking and fails edge checks.

One canonical 666-byte first-party window at 0x2baff80. No credit for the
L1 twin or the five previously registered helper windows. The collector's
tree step 0x238d1b0 fails the extent check in this build (522 vs 554,
model 5 retained). Reserve 0x231e050, allocator and unwind implementations,
the recorder bodies and global linkage are outside the comparison. No gate
change. Next compare the tree iterator's two panic locations and unwind
paths with the previously registered alloc model.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12
and Capstone 5.0.7. [offline.log](offline.log) records flags, versions,
hashes and tests. To regenerate the frozen outputs add `--write` to the
measurement command. Registry regeneration uses `bash "$d/register.sh"`
then `make catalogue`.

```sh
d=research/work-items/RE-009-node115-abci-live-prior
rustc +1.95.0 -vV
python3 -c 'import sys,capstone; print(sys.version.split()[0], capstone.__version__)'
python3 -B "$d/measure.py"
rustc +1.95.0 --edition=2024 --test "$d/probe.rs" -o work/prior30test
work/prior30test --test-threads=1
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_byte_window_overlaps tests.test_byte_windows_io
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

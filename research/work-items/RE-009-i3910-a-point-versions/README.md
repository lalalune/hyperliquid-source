# RE-009 / Issue #3910 — archive point task version evidence

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This is a negative body comparison. No window, byte count, dependency
change or identity gate is requested. Static reads and compilation only.

## Which Tokio source fits the point task?

The [task ownership study](../RE-009-node115-archive-task-ownership/README.md)
left the 422 versus 427 panic line difference unresolved. The
[residual rebuild](../RE-009-i3910-storage-residual-rebuilds/README.md)
used Tokio 1.53.1 for a destructor that does not distinguish the versions.
Here the same [archive reader probe](../RE-009-node115-archive-joins/probe.rs)
is independently linked twice with the real storage crates.

At 0x2b3ddb0 + 0xc1 the spawn loads table 0x6449510. Its first seven
relative relocations select the methods below. Its last three words
give the trailer, scheduler and task id offsets 1056, 32 and 48.
[point_versions.py](point_versions.py) uses these offsets and seven
FDE starts to locate a unique table in each Rust ELF. It follows any
single five-byte forwarder and checks the FDE of the resulting function.

| Slot | #115 start | #115 length | Both builds | Target Tokio source lines |
| ---: | --- | ---: | ---: | --- |
| 0 | 0x2b2be60 | 1681 | 1435 | state 120 and 633, core 373, blocking task 32 |
| 1 | 0x2b2d620 | 21 | 21 | none |
| 2 | 0x2b2cf40 | 68 | 68 | none |
| 3 | 0x2b16f30 | 375 | 228 | core 427 |
| 4 | 0x2b1cbc0 | 674 | 434 | state 387 and 502 |
| 5 | 0x2b182b0 | 128 | 128 | state 502 |
| 6 | 0x2b2ea10 | 200 | 324 | state 502 |

Tokio 1.53.1 agrees at all nine references, seven distinct locations.
1.52.3 agrees at two. In slot zero its state 638 and core 368 differ
from state 633 and core 373. Its core 422 in slot three and state
392 and 507 in the later slots account for the remaining differences.
Each comparison uses the table ordinal, path suffix under src/runtime,
line and column. The full source paths differ. The exact target path
hashes and reference sites are in [records.json](records.json). The
reader's own db/src/block_reader.rs location at 29:26 is checked
separately. The poll and output bodies remain different sizes. These
observations favor 1.53.1 over 1.52.3 for this task, but cannot exclude
other versions or local edits. Equal lengths do not establish identity.

## Reproduce

Run from the root with Python 3.12, Capstone 5.0.7, rustc 1.95.0,
libclang and a C++ compiler. The script creates the two standalone
probe directories under work/storage-a from the included manifest and
lockfile templates. The version and corresponding vendor path are the
only dependency changes. Cargo uses offline locked builds, edition 2021
for the probe, ThinLTO, opt-level 3, checked overflow, one codegen unit
for the final crate, and tikv-jemallocator 0.6.0. The native RocksDB
dependency uses CXXFLAGS="-g0 -O0". No native-library comparison is
made. No executable produced by this probe is run.

```sh
p=research/work-items/RE-009-i3910-a-point-versions
(cd "$p" && sha256sum -c MANIFEST.sha256)
export CARGO_HOME=$PWD/work/storage-a/empty
python3 -B "$p/point_versions.py"
python3 -B -m unittest discover -s tests -p test_storage_a_point_versions_115.py -v
```

[Offline log](offline.log) includes both linked table measurements and
the wrong slot, trailer, column and missing reference controls.

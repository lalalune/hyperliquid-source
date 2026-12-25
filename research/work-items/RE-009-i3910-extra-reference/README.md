# RE-009 · #3910 · Ten additional Storage reference checks

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison at `ff4f64cdc1ce52546e824625647824f2a264e3a4`. No captured executable ran.

The [original classifier](../RE-009-i3910-storage-reference-check/verify.py)
accepts **97 of 100 references** across ten registered first-party Storage
functions outside its original records and the [save sample](../RE-009-i3910-save-reference/).
Nine functions totaling 2,256 bytes pass its all-references test, including
two with zero fields. The remaining three accesses use a mutable cache.
[records.json](records.json) preserves those `cell` classifications.
This adds reference evidence without changing registrations, coverage or gates.

| Start | Inferred role | Bytes | Raw equal | Outside fields | Accepted |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x14ceaa0` | Tracker empty branch constructor | 27 | 27 | 27 | 0/0 |
| `0x14ceac0` | Tracker empty branch visit | 19 | 19 | 19 | 0/0 |
| `0x1696b90` | Shard checkpoint marker | 403 | 332 | 331 | 18/18 |
| `0x232e7d0` | Archive reader projection | 537 | 485 | 485 | 13/13 |
| `0x27731f0` | L4Snapshots visitor text | 25 | 21 | 21 | 1/1 |
| `0x38c2e00` | Current EVM checkpoint save | 1,073 | 974 | 973 | 22/25 |
| `0x3c29090` | Account hash element | 384 | 346 | 344 | 10/10 |
| `0x3c29210` | Contract hash element | 351 | 297 | 295 | 14/14 |
| `0x3c29370` | Storage hash element | 312 | 276 | 272 | 10/10 |
| `0x59ff960` | Checkpoint directory | 198 | 168 | 162 | 9/9 |
| **Total** | | **3,329** | **2,945** | **2,929** | **97/100** |

## What changed in the save probe

The [original snapshot probe](../RE-009-node115-current-evm-snapshot/)
already emits the right 1,073-byte function shape. Its `direct` and
`automatic` wrappers have 236 and 4,114 bytes. The two destinations have
841 and 560. [control-records.json](control-records.json) and
[control-compiler.json](control-compiler.json) keep this unmodified source control.

[stage.py](stage.py) uses a single `DbHub` from the
[marker projection](../RE-009-i3910-marker-reference/db/src/).
The fixture converts ownership once. `Current::save` calls `checkpoint_shard`
and takes the directory from `checkpoint_evm`. The latter also invokes the
shard routine. Taking the exported EVM function's address retains a second
use. The resulting direct call field at +0x312 reaches `0x1692ca0` and the
GOT field at +0x335 reaches `0x1692ff0` through `0x64e2080`. The other
23 field records, save bytes, RELA triples and normalized unwind are unchanged.
The two callees agree in 692/841 and 482/560 raw bytes, respectively, and
in all 685 and 476 bytes outside 39 and 21 relocations. Their normalized
unwind records also agree. They are supporting evidence outside this total.

[experiments.log](experiments.log) retains two exploratory rejects as
abbreviated instruction diffs with addresses elided. Exporting both helpers
adds an indirect call, giving 1,074 bytes. A separate local copy promotes
hub members into arguments, giving 1,079 bytes. Neither was selected.

## Static checks and limits

- [review.py](review.py) extracts actual STT_FUNC bytes, four-byte RELA
  fields and normalized frames before opening the node. [compiler.json](compiler.json)
  hashes the compiler-only record projections. It excludes the audit's
  destinations, classes and partially filled body. Fresh `refs.windows`
  performs the recursive search. The unchanged `verify.check` then checks
  all records. For portability only the staging prefix above the vendor
  directory in a compiler Location is replaced. Both path forms are tested.
- [check.py](check.py) checks the unplaced bytes and RELA triples against
  the prior Rust sources. It overwrites all ten ranges with zeroes and again
  with `0xcc` before resolving addresses. It reuses the
  [wave 2 rules](../RE-009-i3910-storage-relocations-wave2/rebuild.py)
  for 99 fields. The [wave 1 visitor](../RE-009-i3910-storage-relocations-raw-equal/)
  has two literal prefixes. The longer one continues with ` with 4 elements`.
  Independently, the adjacent visitor at `0x27731d0` anchors the unique
  sequence of two NodeInfoRequest messages, the compiled L4Snapshots text
  at `0x6412ec` and `variant identifier`.
- [placements.tsv](placements.tsv) reports 26 PC32, 21 PLT32 and 53 GOTPCREL
  fields. Each encodes the symbol or slot address plus the signed addend
  minus the field address. Both trials reproduce 3,329/3,329 bytes.
  [Disassembly](disassembly.tsv) recovers all field boundaries from 762
  instructions. [comparison.json](comparison.json) retains raw differences
  and FDE bounds. Range, normalized CIE, CFA including padding, personality,
  LSDA and types agree for all ten roots. This uses the existing unwind
  reader's decoded representation.
- The 38 code, 16 data, 40 symbol and three Location matches have the
  [reference audit's](../RE-009-i3910-storage-reference-check/) scope.
  The three PC32 accesses at `0x38c2e00` +0x43, +0x3bc and +0x3db reach
  offsets 24, 0 and 24 of `0x64f01c0`. Two external witnesses locate that
  cell. Both Rust builds have [the same 32 initial bytes](cells.json),
  including state 3 and one relocated callback at +0. The 46- and 47-byte
  callbacks differ from the 2,364-byte `0x1568de0`. Runtime contents,
  exact callback identity, full transitive equivalence and file effects
  remain open.

## Reproduction

Use the repository root with #115, Python 3.12 and Capstone 5.0.7.
The first check needs no compiler. It rejects both wrapper promotions,
296 damaged records, 3,329 one-byte changes and 20 length changes.

```sh
p="$PWD/research/work-items/RE-009-i3910-extra-reference"
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For the full compiler replay use Linux x86-64, Rust 1.95.0 with its standard
library, a populated offline Cargo cache, the repository vendor trees,
GNU patch, C/C++ build tools and libclang. [build.sh](build.sh) uses a new
scratch tree. The lock patches add shlex 1.3, use cached jiff 1.1.1 and
rustc-hash 2.1.5, and select repository paths including revm-bytecode 41.
Archive and snapshot use the existing bindings-only RocksDB probe, disable
default compression features and omit native linking with `-Clinker=true`.
Their evidence comes from post-ThinLTO ELF objects. The other probes link
normally. No probe needs to run. This is a comparison harness, with no
claim about the original Cargo graph or a complete node link.

```sh
d=$(mktemp -d)
nice -n 18 bash "$p/build.sh" "$d/build"
(cd "$d/build/layout" && sha256sum -c "$p/staged.sha256")
nice -n 18 python3 -B "$p/review.py" "$d/build/objects" "$d/export"
for f in compiler.json records.json control-compiler.json control-records.json cells.json
do
    cmp "$p/$f" "$d/export/$f" || exit 1
done
```

[offline.log](offline.log) includes the clean one-CPU Boat build, compiler
and classifier outputs, 35 staged source and manifest checks, and local
replay. A second extraction used earlier objects for the six unchanged
profiles and the clean joined objects. All five output files agree.

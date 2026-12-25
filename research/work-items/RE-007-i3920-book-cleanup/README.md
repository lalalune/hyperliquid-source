# RE-007 #3920 · Empty book and append cleanup

Component `dex-registry`, Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `3ec973d625a1aced38545d4d46000651ed099323`. Static, non-UI evidence.

## Result

The [earlier constructor probe](../RE-007-node115-i3920-pair-a/) left a
154-byte index drop and a 254-byte array drop. Each constructor now
reproduces its own index, side array and cold initializer in the same
compiler invocation. PerpDex also reproduces the out-of-line Half drop.
The five cleanup targets below agree on **1,159/1,305 raw bytes** and
**1,145/1,145 bytes outside 40 emitted relocation fields**. Every
instruction byte agrees after resolving those fields at the observed
destinations. The earlier negative results remain intact.

| Complete ELF VA interval, end exclusive | Source role | Raw | Outside fields |
|---|---|---:|---:|
| `0x38eea60..0x38eeb14` | PerpDex index | 152/180 | 152/152 |
| `0x242cc40..0x242ccf4` | Spot index | 152/180 | 152/152 |
| `0x38ed080..0x38ed0ce` | PerpDex side array | 66/78 | 62/62 |
| `0x242d670..0x242d81c` | Spot side array | 392/428 | 388/388 |
| `0x38f0490..0x38f0647` | PerpDex Half | 397/439 | 391/391 |

The [feature experiment](features.json) holds the earlier `book.rs`
source and eight codegen units fixed. The only varied compiler inputs
are the hashbrown switches below and the allocator interface they import.
Both constructors remain equal outside fields. The 180-byte case also
passes full destination and unwind checks at both index VAs.

| hashbrown 0.15.2 configuration | Index bytes | Side array bytes |
|---|---:|---:|
| Neither switch | 154 | 254 |
| `allocator-api2` | 154 | 254 |
| `inline-more` | 179 | 254 |
| Both | 180 | 254 |

All four 254-byte sections agree with the unplaced code and field
offsets, kinds and addends of **full-book cleanup at `0x3f20150`**.
The append build below binds that body to its own callees. No claim
that the historical object's callees have the same implementations.

## Which cleanup runs

The PerpDex call at `0x3f10952` reaches `0x38cca40`. The second call at
`0x2c53c01` reaches `0x23e6390`. Both callers copy 288 bytes through
`memcpy` slot `0x64df508`. For each 477-byte constructor, the call at
decimal +432 invokes an 83-byte cold initializer (`0x3f11000` or
`0x26a0430`) with a single call to `0x5c9fdb0`. The exception table
routes that range to +442. The index and side cleanup calls at +450
and +458 land at +471 on a second unwind. The normal resume call sits
at +466. [Independent tests](test_records.py) read call destinations
from the authenticated executable load segments and check these
landing pads in both the object and target tables.

* **PerpDex partial construction.** The 78-byte array drop advances a
  cursor by 32 up to 64. Its ordinary call at +30 and remaining-side
  unwind call at +59 both reach the 439-byte Half drop. This drop uses
  the ring at `0x458ba10` and tree paths through `0x3904420`,
  `0x392f260` and guard `0x38f4f90`.
* **Spot partial construction.** The 428-byte body contains both side
  paths. Ring calls at +101 and +265 reach `0x24fa0d0` and land at
  +365. Iterator calls at +166 and +341 reach `0x2480ed0` and land at
  +360. The remaining-side call at +409 reaches `0x24296d0`.
* **Failed growth after successful construction.** The full 114-byte
  [PerpDex append](../RE-007-node115-dex-registry-register-asset/)
  at `0x3f10940` compares here with the real probe constructor as its
  callee. Its growth call through `0x64e6010` reaches `0x43bce50`
  (100 bytes), then `0x43bd550` (233 bytes). Its landing pad at +87
  drops the entire book at `0x3f45b50` (837 bytes) via a call at +95.
  That destructor drops sides at book offset 168 through `0x3f20150`
  (254 bytes), with remaining Half at `0x3f45ea0` (116 bytes).
  This accounts for three distinct array bodies in the same ELF.

## Build and comparison scope

[model.rs](model.rs), [entries.rs](entries.rs), [caller.rs](caller.rs)
and [jem.rs](jem.rs) are MIT layout probes. They adapt the earlier
constructor, [level map](../RE-001-node115-paired-level-maps/),
[order layout](../RE-008-fam-a-order-decoders/state/l/src/book.rs) and
[allocator ABI](../RE-001-node115-l1map-sampler/jem.rs). The compiler
checks sizes of 128 bytes per level, 136 per outer row, 24 per priority
row, 32 per Half and 288 per Book. The PerpDex layout also checks a
272-byte slab entry and 112-byte user row. In the latter, the vector,
map and first-dropped field sit at +24, +56 and +88 per `0x452c1b0`.
The grouping of the intervening word is inferred. Spot models empty
tracker, slab and user storage. The nonzero key, exact market and price
types, hasher, live payloads and behavior of nonempty books remain
inferences. The unit hasher serves only to construct empty storage.

[build.sh](build.sh) compiles the repository L1Map, licensed vendored
equivalent 1.0.3, hashbrown 0.15.2 and indexmap 2.7.1 with the
[MIT allocator interface](../RE-001-node115-fam-a-type-drop-glue/harness/a/src/lib.rs).
The allocator is an ABI projection. No original Cargo graph or
linker placement is inferred. Codegen uses rustc 1.95.0
(`59807616e`, LLVM 22.1.2), x86_64-unknown-linux-gnu, edition 2024,
`-O`, checked overflow, ThinLTO, saved objects and disabled final linking.
Function pointers keep relevant generic instantiations visible.
The inline thresholds are experimental settings.

| Profile | Codegen units and retention | Qualified FDEs | Raw | Outside fields |
|---|---|---:|---:|---:|
| `perp` | 4, level lookup and priority tree | 11 | 3,877/4,173 | 3,858/3,858 |
| `spot` | 4, iterator and ring, threshold 300 | 7 | 1,599/1,776 | 1,589/1,589 |
| `trees` | 2, iterator and level row, threshold 350 | 4 | 3,041/3,149 | 3,041/3,041 |
| `append` | 16, separate Book crate, growth and drop roots | 23 | 4,967/5,673 | 4,942/4,942 |
| **Distinct positive intervals** | **7 repeated append intervals counted once** | **38** | **11,802/12,902** | **11,756/11,756** |

[verify.py](verify.py) follows compiler symbols from the roots and
compares complete post-ThinLTO function sections to complete target
`.eh_frame` FDE ranges. It checks instruction boundaries, decoded
PC-relative destinations, symbol roles, addends, target FDE starts,
dynamic slots, the unwind PLT stub and the nearest prior register
writes for 29 indirect deallocation calls. The latter is a static
instruction check. It does not prove general control-flow dominance.
[records.json](records.json) holds raw source and target hex, hashes,
per-field references, difference offsets, call sites and unwind data.

Across the 38 distinct intervals, no complete unplaced body is raw
equal. The only excluded bytes are 285 four-byte RELA operands (34
PC32, 113 PLT32, 136 GOTPCREL, two GOTTPOFF) and the two three-byte
IE-to-LE TLS opcode rewrites preserving R12 at offset -1104. All
placed bytes must agree, including these 1,146 bytes. The empty tables
at `0x646f048` and `0x642edb0` point to the same 16 FF bytes at
`0x450150`. The B-tree source locations agree exactly. Hashbrown
locations at lines 2489 and 169 have matching suffixes, lines and
columns with different vendor path prefixes and lengths.

CIE, CFA and LSDA comparisons resolve link-time pointers using
[the unwind reader](../../../tools/unwind_compare_115.py), including
`rust_eh_personality` at `0x5cad7b0`. Each of 33 distinct nonempty
exception tables agrees in full (972 bytes). Four trailing
`DW_CFA_nop` bytes distinguish the object FDEs for `0x2447830` and
`0x3f10940`, and the repeat of `0x458ba10` in `append`. Other frame
comparisons are equal after pointer resolution.

## Tests and boundaries

[Offline logs](offline.log) cover two fresh builds, replay, feature
controls and four independent tests. Counting each positive interval
once, the verifier rejects 25,804 one-bit mutations (one per byte on
each side), 114 length or shift changes, 285 altered addends, 66
alternate valid destinations that pass masking alone, and 109 frame
mutations. Shortening the queue payload retains the parent but gives
447/439 bytes for the Half drop. With default inlining, Spot keeps the
constructor and produces 78/428 for its array.

The positive intervals come from separate builds. The following
same-build failures remain in the records and outside the positive
denominator.

* `spot` emits 1,257/1,030 at `0x2480ed0` and 210/243 at `0x24ac1a0`.
  The isolated `trees` profile reproduces both and the distinct 938-byte
  children at `0x244a820` and `0x2447830`. Only LLVM's local promotion
  suffix is ignored when identifying the two original symbols.
* `append` shares one array symbol between constructor and Book cleanup.
  This produces 254/78 at `0x38ed080`. It gives 958/938 at `0x3904420`
  and 14 non-field differences at equal length 849 at `0x392f260`.
  All three compare in `perp`. The user tree at `0x392feb0` (311/203)
  and user row at `0x452c1b0` (174/176) remain unresolved here.

## Reproduce

Run from repository root on Linux x86-64 with Bash, Rust 1.95.0,
Python 3.12.3 and Capstone 5.0.7. Choose fresh scratch names under
`work/`. The recorded runs restricted the processes to one CPU with
`taskset`. Default replay compares the report to the saved JSON.
`--write` was used only for initial generation.

```sh
set -e
p=research/work-items/RE-007-i3920-book-cleanup
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/book-clean1 controls
bash "$p/build.sh" work/book-clean2
python3 -B "$p/verify.py" work/book-clean1 work/book-clean2
python3 -B "$p/test_records.py"
bash "$p/features.sh" work/feature-clean1
bash "$p/features.sh" work/feature-clean2
python3 -B "$p/features.py" work/feature-clean1 work/feature-clean2
```

No captured code, probe executable, chain or network operation ran
during comparison. No duplicate registration or gate is requested.
The runtime callees, allocator internals, large Spot caller, ownership,
component behavior and whole-ELF identity remain open. Can distinct
crate instantiations retain both PerpDex side destructors in a single
build while preserving the two growth paths?

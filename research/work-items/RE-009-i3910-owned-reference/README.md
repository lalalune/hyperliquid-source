# RE-009 #3910 · Owned-directory references

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Change types include non-UI reconstruction evidence. This asks which
referents actually compile with four existing Storage-related callers.
The ArcInner destructor retains its Rust core ownership.

## Results

The unchanged [reference check](../RE-009-i3910-storage-reference-check/verify.py)
accepts **152 of 160** fields as equivalent. The [previous four rows](prior.log)
had 145. Four code references and three source coordinates improved.
No earlier equal field regressed. All 160 offsets, relocation kinds,
comparator deltas and resolved destinations stayed fixed.

| Start | Caller | Unplaced equal bytes | Placed bytes | Equal fields before → after | Left in classifier |
| --- | --- | ---: | ---: | ---: | --- |
| `0x16961b0` | Directory constructor | 1,280 | 1,401 | 33 → 35 of 35 | None |
| `0x1696780` | ArcInner cleanup | 175 | 231 | 10 → 11 of 14 | 3 cells |
| `0x57c4420` | Core hub directory map | 439 | 508 | 19 → 20 of 21 | 1 cell |
| `0x57c6530` | Open with owned directory | 2,667 | 2,948 | 83 → 86 of 90 | 4 calls |

[records.json](records.json) contains four full records for
`verify.check(target, row)`. [objects.json](objects.json) contains their
original post-ThinLTO ET_REL text, symbols, RELAs, unwind records and
available literal payloads. The three selected links use whole callers,
including cleanup. No fields were combined across variant builds.

These are two different tests. The placement test predicts **all 5,088
caller bytes**, the CIE, FDE and LSDA for each caller. It checks where
each instruction points. The reference test also compares the compiled
referent with the item found at that address. It still reports four
writable cells and four different compiled helpers. These callers were
already placed in the [owned placement packet](../RE-009-i3910-owned-placement/README.md).
No new registered windows, denominator change or milestone credit are proposed.

## What compiled together

* [generate.py](generate.py) combines the Foundation registration token
  with the directory implementation in a private probe. It replaces
  `Singleton::new` with `Registration::strict` and retains the registration
  lifetime in the directory. Keeping the generic fallback crate-private
  keeps the names mutex local. In the same link the constructor calls
  the 442-byte strict path at `0x1560e30` through its slot. The 231-byte
  ArcInner destructor calls the 347-byte release at `0x1570bf0` and its
  exceptional path calls the registration cleanup at `0x1696730`.
  Public fallback visibility yielded 441 and 340 bytes. Building the
  latter as PIE did not resolve those differences.
* [hub.py](hub.py) retains the optional-root Display from RE-015, uses
  `global_constants::STATIC_CONFIG` and collects the two real
  `RocksDbShard` keys with `Arc<OwnedDbDir>` using the production
  `core_directories.rs` expression. The six-unit hub crate also exposes
  a single-directory acquisition root. The link matches the 508-byte
  caller, the 370-byte map collector and the 400-byte vector collector.
  [chain.json](chain.json) verifies all 23 immediate references in the
  latter two, including the directory constructor. The four-unit version
  retained the caller but changed the collector to 457 bytes. A separate
  five-unit acquisition wrapper passed the immediate caller comparison
  but missed the vector collector at the map collector's `+0x14`.
* [open.py](open.py) uses the repository's shard guard and its separately
  compiled `CoreHome` Display. Retaining the EVM guard alongside the core
  check yields the 825-byte helper at `0x5a007c0`. The inline Display in
  the original ownership probe also yielded 825 bytes but swapped stack
  slots and changed the vector helper from 643 to 659 bytes. Separate
  typed retention of I/O errors and both column family iterators did not
  fix those misses. The selected two-unit build keeps overflow checks on.
* Three coordinates were supplied to the source generators from the
  known panic locations. They are `db/src/owned_db_home.rs` at line 21
  column 9 and line 72 column 37, and `db/src/rocks_db.rs` at line 58
  column 49. The guard uses the earlier line 85 column 13 in
  `db/src/db_home.rs`. These are deliberate line, filename and indentation
  choices. They establish a reproducible compiler location match and
  leave original source spelling unknown.

## Independent placement and remaining mismatches

[check.py](check.py) replays the disjoint code, data and slot discovery
from RE-009-i3910-owned-placement. The caller bodies stay unavailable
to the resolver. Three compiler symbol tests distinguish registration
from the earlier singleton fixture. The resolver applies the new
unlinked addends directly, including the interior literal references
at `0x16961b0+0xcb` and `0x57c6530+0x7b6`. It then compares every byte
without masks. [bindings.tsv](bindings.tsv) separates the instruction
target, including indirect slots, from the resolved referent. Unwind
placement uses the unchanged packet's other producer rows to preserve
packed frame groups, including the preceding EVM owner. The comparator
hashes code with each listed four-byte relocation zeroed and keeps its
original rules for pointer-bearing data and Rust source paths.

Three cleanup fields select the shared `BUILD_MODE` at `0x64f01c0`,
with deltas 24, 0 and 24. Disjoint directory metadata code uses the same
base and two state references. The core guard and partial action formatter
both use GOT slot `0x64e0918` for `STATIC_CONFIG` at `0x64f06c0`.
These independently bound addresses do not determine runtime state.
The comparator leaves the four fields as `cell`.

The selected open still calls a 170-byte I/O error drop at offsets
`0x74c` and `0x986` where the node has 206 bytes at `0x57e1970`.
It calls a 922-byte dying iterator at `0x800` and `0x84d` where the
node has 938 bytes at `0x51df460`. [controls.json](controls.json)
retains the rejected and alternate records.

* Moving LLVM's cold-callsite inline threshold from 50 to 51 fixes
  both I/O calls but increases both `OptionsMustOutliveDB` drops from
  161 to 187 bytes, regressing six references. Limiting the dead-store
  walk to zero produces a 938-byte iterator with different registers
  and store order. Neither change improves the selected row.
* Retaining the address of the I/O drop produces a
  [2,948-byte near match](glue.json) with the same 90 relocation
  descriptors. The two opcodes at `+0x747` and `+0x981` become
  `lea` instead of the node's `mov`. The checker rejects this body.
* Omitting the exercise root yields a 1,147-byte caller and a
  6,343-byte out-of-line `open_cf`. The [compiler call chain](trace.json)
  reaches both matching helpers. Their [13 references](drops.json) pass
  the same checker. Both Rust symbol hashes are retained across the
  two builds even though the bodies differ. This control does not close
  the four calls in the selected 2,948-byte row.

* The [forced-inlining experiments](inline.log) used independent
  scratch copies of the vendored crate. Marking only `open_cf` always
  inline moved the call boundary to `open_cf_descriptors_internal` for
  the reduced roots. The resulting caller was 1,171 bytes. With both
  annotations it was 2,927 bytes. The normal two-unit caller retained
  its four mismatches in the former experiment. Changing unit counts
  to 3, 4, 8 and 16 with both annotations produced different extents.

## Offline evidence

The [fresh build log](build.log) and [comparison](repeat.log) are
from Linux x86-64 on existing Boat 08, one pinned CPU at nice +18.
Both builds yielded byte-identical `records.json`, `chain.json`,
`drops.json`, `controls.json` and [static replay](replay.log). The
compiler text, relocation triples, CIE, FDE and LSDA agree across
runs for every selected caller. Unstripped compiler symbols and
path-dependent metadata can vary with the scratch directory. This
changes some raw JSON file hashes. Directory prefixes in logs are
replaced with `$BUILD`, `$ROOT` or `$CARGO_HOME`. The build retains
warnings from dependencies including bindgen, rocksdb and the existing
global-constants implementation. The static check also passed with Python
optimization enabled. No linked experiment or captured executable ran.

## Reproduction and scope

From the repository root, use Python with pyelftools and Capstone and
the pinned artifact. The replay uses the repository
reference checker unchanged. It checks the complete four records, two
collector records, two alternate helper records, all retained controls,
5,088 byte flips, 160 wrong destinations, four truncations, four omitted
fields, 12 damaged unwind records and five wrong slot or cell choices.

```sh
p=research/work-items/RE-009-i3910-owned-reference
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
python3 -OB "$p/check.py"
```

A fresh offline Linux x86-64 compilation uses Rust 1.95.0, a populated
Cargo cache, libclang and the original repository probes. Run it from
the repository root with a new scratch directory. [inputs.sha256](inputs.sha256)
pins the primary source files. [build.sh](build.sh) runs all inspection
builds in sequence. The compiler extraction uses `compiler.py` from the
owned placement packet.

```sh
d=work/owned-reference-rebuild
nice -n 18 bash "$p/build.sh" "$d"
cmp "$p/records.json" "$d/records.json"
cmp "$p/chain.json" "$d/chain.json"
cp "$p/bindings.tsv" "$d/"
python3 -B "$d/check.py"
```

The [additional inlining variants](inline.sh) can be repeated with
`nice -n 18 bash "$p/inline.sh" "$d"` after the build. They rebuild
the Rust rocksdb and cache libraries from the scratch source using the
same native bindings and compression features.

[prepare.py](prepare.py) redirects six dependencies to existing same-version
vendor trees in a scratch Cargo copy. Offline resolution there also selected
the vendored shlex 1.3.0 and omitted getrandom 0.4.4 and r-efi 7.2.0.
The core probe's existing wrapper marks `open_raw` non-inline on a private
copy and checks its before/after hashes. The archive for native RocksDB
is empty and the inspection link permits unresolved symbols. **Do not run
the links.** These are Rust code-generation experiments. Native RocksDB
implementation equivalence, runtime initialization, complete dependency
closure and whole-ELF identity remain unproved.

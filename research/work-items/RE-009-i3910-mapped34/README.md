# RE-009 #3910 · Four shared functions in the mapped Storage inventory

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `179a52a43aab2940dcc59a4d27a533f2aab40afc`. Can the 49 compiler
relocations in four existing functions be placed with all four bodies hidden?

**All 2,597 bytes match without masks after placement.** This adds 190 raw
matches at existing extents. The [mapped inventory](../RE-009-i3910-storage-integration/mapped.tsv)
excludes these rows from the counted Storage functions. [Prior rows](prior.json)
retain the upstream IDs, labels, owners and original masked candidates from
`fp-assets.json`, `assets-p02.json` and `fp-foundation.json`. No component gate
or ownership change follows.

| Start | Owner and reconstruction | Before raw | Outside fields | Fields | After raw | LSDA bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `0x2c6fa00` | Assets, name to asset, dex list at +0x7c0 | 890/940 | 888/888 | 13 | 940/940 | 37 |
| `0x2c6fdb0` | Assets, name to asset, dex list at +0x1330 | 890/940 | 888/888 | 13 | 940/940 | 37 |
| `0x46aa470` | Assets, spot pair name | 210/246 | 210/210 | 9 | 246/246 | 0 |
| `0x2dabca0` | Foundation, SmallMap of precompile results | 417/471 | 415/415 | 14 | 471/471 | 53 |

## Observation and inference

[Compiler records](compiler.json) came from fresh Linux rustc 1.95.0 linked
probes with ThinLTO, retaining the relocatable post-LTO objects. Exactly one
STT_FUNC in each applicable link reproduces each prior unlinked source slice.
The original fields are 4-byte PC32, PLT32 or GOTPCREL, all zero with addend
−4. The two parsers differ outside the relocation fields. The four complete
FDE extents match. Parsed CIE, call frame instructions including padding,
personality, exception tables, action filters and call sites also match. The
[unwind comparator](../../../tools/unwind_compare_115.py) compares link-time
pointers through their referents. These are parsed unwind comparisons. No
additional raw unwind sections are claimed.

Historical packets already document some addresses. Several boundary names
also contain addresses. Those hypotheses were visible during the work.
The reproducible placement derives destinations from disjoint bytes, ELF
metadata and compiler records, without using those numeric suffixes,
historical linked operands, target body hashes or a measured sibling.
[blind.py](blind.py) checks the artifact digest, overwrites all four complete
ranges before constructing the image, then builds the lookup indices.
[predict.py](predict.py) places only the actual RELA fields at `P` with signed
`S + A - P`, using the selected GOT slot or PLT entry where applicable.
The full [prediction record](predictions.json) and [output](placed.bin)
are identical for 0xcc and 0x00 holdouts. [verify.py](verify.py) opens the
original image only in the separate comparison step. The
[results](records.json) include before and after mismatch lists and frame
records.

### Asset parsing

* The [existing model](../RE-004-node115-asset-name-parse/harness/l1/src/parse.rs)
  supplies four call boundaries. The 74, 70, 77 and 77-byte stubs and its
  1,035-byte error drop have no matching disjoint FDE. Their bodies receive
  no credit. A unique disjoint FDE at `0x46aa760` contains the PURR/USD
  immediate, final C, @ and # comparisons, 100,000,000 bound and 0x68 and
  0x1a2 stores. This supports the inferred numeric parser role independently
  of its [earlier 1,029 vs 1,048 byte near miss](../RE-004-i3908-p02v-assets-near-miss-extents/README.md).
  The independent [spot-number](../RE-004-node115-spot-numbers/README.md)
  483-byte reconstruction selects only `0x46aa570`.
* Of 720 disjoint FDEs containing a little-endian 10,000, only `0x421a8b0`
  has the required scale, 32-byte row stride and both result tags. It also
  calls bcmp and memcpy and uses the same `l1/src/asset/pdi.rs` line 32,
  column 14 panic location twice. The GOT slot is `0x64e69b8`.
* Eight CharSearcher candidates and two dex bodies survive their compiler
  masks. 27 other FDEs have the same consecutive splitter, dex and perp
  call sequence. All use `0x43cd290`, `0x64e6a68 → 0x446af70` and
  `0x64e69b8 → 0x421a8b0`. The dex alternative at `0x446b070` has its own
  slot `0x64e6c18`. The sequence resolves the otherwise ambiguous copies.
* Seven 842-byte [error drops](../RE-001-i3925-vaults-error-drop/README.md)
  match after masking their own fields. Four of the 27 callers also use
  matching cleanup code. The closest such caller, `0x2c425d0`, selects
  `0x2c94f00`, also the nearest matching function to both held-out parsers.
  **Four fields use this locality inference**, +0x317 and +0x39a in each
  parser. The alternative choices include `0x42320d0` and `0x5630000`.

### Pair display

The [Rust display probe](../RE-004-i3908-p02a-small-readers/harness/l1/src/names.rs)
has two aligned 4-byte chars and the three-byte format descriptor
`c0 c0 00`. There are 55, 25 and 8 aligned .rodata occurrences respectively
and two GOT slots for the same unsigned Display code. Twelve disjoint
functions have the same sequence of seven data and GOT references. They
agree on `@ = 0x45a1d0`, `# = 0x45a124`, char Display slot `0x64dfee8`,
unsigned Display slot `0x64df6c8`, descriptor `0x433517` and format_inner
slot `0x64df6e8`. This selects the usize slot over `0x64e0a98` even though
both slots point to `0x1689420`. The u64 layout anchor and newly compiled
usize Display produce the same code candidates.

### Precompile map

The [map probe](../RE-001-node115-map-builders-2da6f50/README.md) uses
88-byte rows. The four-unit build supplies the constructor and a unique
shrink_to at `0x24d42d0`. Its 2,984-byte tree helper fails. The same
FromIterator symbol in the ten-unit build has one 447-byte match at
`0x23a4300`. That function independently selects `0x26ce820` among three
insertion sorts. It and all three disjoint readers `0x27b4150`,
`0x27dbb20` and `0x2813940` call `0x2325100` among three row drops.

**Three fields use an inference about retained references.** For ten vector
and two deque drop copies and three stable sorts, [lookup.py](lookup.py)
checks all possible rel32 field positions in disjoint .text for references
to each entry or its GOT slot. It also checks other dynamic relative
pointers. Each group has exactly one copy without such a surviving use.
This predicts the vector `0x2de0200`, deque `0x2de5790` and sort slot
`0x64e8570 → 0x4f406a0`. The vector reaches the same row drop. The tree's
separate sort goes via `0x64e5310` to `0x4f407c0`. The remaining sort
slot `0x64e5170` has three uses. An absence of these reference forms alone
cannot prove linker liveness or rule out computed uses.

The 284-byte typed driftsort helper still differs. Its three candidates
come from the [88-byte layout probe](../RE-001-node115-rust-core-p06-driftsort-main/README.md).
This selects a call destination without establishing the typed helper,
its comparison closure or the Bytes vtables. Dynamic imports are bound
from ELF metadata. Additional [unlinked anchors](anchors.json) include
the two jemalloc entry points, checked with their recorded x86-64 GOT and
TLS relaxations. No relaxation or mask applies to the final four bodies.

## Replay

The [build log](compile.log) includes the initial missing chrono staging
error and a name error in the first scratch extraction, followed by the
successful runs. Scratch prefixes were removed. The corrected extraction
reproduces exactly from the retained objects. [Linux checks](linux.log)
also reproduce [the offline log](offline.log) and its output hashes. No
captured executable or probe was run. The tests reject 142 alternative
operand choices, 49 missing and 49 shifted fields, all 2,597 individual
low-bit flips, eight ±1 shifts, four truncations and both swapped parser
layouts. The remaining inferences concern *why* a particular helper copy
was linked. Actual displacement bytes agree at all 49 fields.

Run from the repository root with Python 3.12, NumPy and Capstone 5.0.7.
The static comparison uses the saved compiler extraction. Linux x86-64
Rust 1.95.0 and the vendored sources are needed to repeat the build.
Use a new scratch directory. The commands write a proposal there and
leave the registry unchanged.

```sh
set -eu
p=research/work-items/RE-009-i3910-mapped34
out=$(mktemp -d)
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/inputs.sha256"
{
  python3 -B "$p/predict.py" "$out/cc" cc
  python3 -B "$p/predict.py" "$out/zero" 00
  python3 -B "$p/verify.py" "$out/verified" "$out/cc" "$out/zero"
} >"$out/offline.log"
cmp "$out/offline.log" "$p/offline.log"
cmp "$out/cc/placed.bin" "$p/placed.bin"
cmp "$out/cc/predictions.json" "$p/predictions.json"
cmp "$out/verified/records.json" "$p/records.json"
```

For the Linux build, continue with the same variables. The 32 vendor
trees are pinned to the baseline. The first-party harnesses, unlinked
anchor pools, field records and analysis tools have SHA-256 pins.

```sh
pin=179a52a43aab2940dcc59a4d27a533f2aab40afc
while read -r tree vendor_path; do
  test "$(git rev-parse "$pin:$vendor_path")" = "$tree"
  git diff --quiet "$pin" -- "$vendor_path"
done < "$p/vendor-trees.txt"
nice -n 17 bash "$p/build.sh" "$out/build"
python3 -B "$p/capture.py" "$out/build" "$out/compiler.json"
cmp "$out/compiler.json" "$p/compiler.json"
```

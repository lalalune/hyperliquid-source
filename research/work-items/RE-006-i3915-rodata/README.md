# RE-006 #3915 · Which read-only objects do the orderbook consumers use?

Component `orderbook`. Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses.

Two independently compiled Rust object trees yielded **618 previously unregistered
windows, 18,190 bytes**. Every byte compares equal in the file image without a
data mask. The allocation follows a verified use. It assigns 611 windows
(18,057 B) to orderbook and tags three Rust core diagnostic windows (129 B) and
four serializer constants (4 B) as dependencies. This is evidence of use.
Shared data may have other consumers. No code bytes, pointer arrays, vtables,
function totals or completion gates are requested.

## Selection and result

The historical [orderbook inventory](../RE-006-i3915-orderbook-ownership-inventory/)
at `6f1628e49f4ed8b7069be7ae845d3c427ec3b7e0` supplies 1,547 functions with
owner orderbook and class reviewed-first-party or core-file. The same selection
at `540456efba8cb704a9b9614bd9c6be8e1917f581` adds 86. Two Tif debug helpers
are tracked separately. Each of the 1,635 intervals in [consumers.tsv](consumers.tsv)
must match the actual FDE start and end in the target. These lists are a bounded
sample. They omit other classes such as calls-core.

[sites.tsv](sites.tsv) accounts for 1,808 distinct RIP-relative destinations
in `.rodata`. The baseline uses the 27,490 registered node #115 `.rodata`
intervals at `540456ef`, including earlier work from other components. Each
address is counted once, even when it names an interior subtable or a vector tail.

| Distinct reference starts | Baseline | Added | Still open | Total |
| --- | ---: | ---: | ---: | ---: |
| Earlier inventory LEAs | 1,045 | 603 | 44 | 1,692 |
| Additional LEAs | 6 | 0 | 42 | 48 |
| Other inventory loads | 44 | 20 | 1 | 65 |
| Tif helpers only | 2 | 1 | 0 | 3 |

This takes LEA starts covered from **1,051 to 1,654 of 1,740**. It does not
estimate the number of distinct underlying Rust objects. Some labels are
only reached through arrays. A single comparison may contain multiple starts.

| Comparison unit | Windows | Bytes |
| --- | ---: | ---: |
| Unmerged Rust input section | 474 | 10,355 |
| ELF merge-pool entry | 30 | 280 |
| ELF string including its terminator | 2 | 144 |
| Promoted UTF-8 string reached through a verified array | 41 | 931 |
| Complete PC32 input section from a matched consumer | 48 | 6,008 |
| Linked enum dispatch projection | 12 | 216 |
| Diagnostic projection | 5 | 166 |
| Direction slice projection | 2 | 10 |
| System-user projection | 4 | 80 |

## Evidence and source mapping

[records.json](records.json) retains source names, object sections, input offsets,
operand bytes, compiler and target hashes, table destinations and rejected
label pairings. [compiled.bin](compiled.bin) packs the independent outputs
in ascending address order. [offline.log](offline.log) records compilation,
controls, comparisons and the separate repository coverage check.

* For 595 windows, a complete optimized Rust function with the same extent as an
  inventory FDE matches its instruction bytes outside actual zero-initialized
  ELF PC32, PLT32, GOTPCREL, GOTPCRELX or REX_GOTPCRELX relocation fields.
  The decoder checks the four-byte operand positions. Literal recovery requires
  PC32 and the displacement equation including the relocation addend and any
  bytes following the operand. All resolvable direct literal peers must agree.
  Two inputs resolve to strong definitions in sibling codegen units of the same
  crate hash. Source paths and symbols in reports omit volatile compiler hashes.
  This method found 193 distinct consumer witnesses. A code comparison here
  does not establish the identities of every linked helper.
* An indirect witness must have a complete promoted array, equal stored lengths
  and bytes, an input address relocation at each slot and a target RELATIVE
  addend resolving to an equal complete UTF-8 unit. All slots are checked,
  including those already compared elsewhere. 29 arrays witness 41 strings.
  No pointer bytes are included. A linked switch uses each input RELA cell's
  real `S + A - P`, with a decoded LEA per subtable and a local instruction
  boundary for every destination. There are 1,502 cells across 83 subtables.
* [anchors.rs](anchors.rs) and [projections.rs](projections.rs) supply eleven
  further windows and corroborate four already matched windows. For example,
  `0x43f060` is the 45-byte three-argument crossed-book template used at four
  sites. The inner 132-byte Book template at `0x44bac0` is reached at
  `0x241e61c` in the rebuilt [formatter](../RE-006-i3915-crossed-book-format/).
  The two assertions at `0x5ed6b6` and `0x937ff2` use location records in
  `impl_insert_order.rs`. The map diagnostic at `0x9171a2` is shared
  first-party text from `base/src/l1_map/entry.rs`. Tif formatter LEAs at
  `0x25eacf9`, `0x25fe8b4` and `0x25fe905` use the five 64-bit lengths
  at `0x5f2648`. The integrated codec produces 3, 3, 3, 14 and 17 and
  agrees with all five resolved pointers from `0x6433d50`. The 256-element
  scale at `0x60d448` uses successive rounded binary64 multiplications by ten.
  Seven indexed divisions use byte exponents. The system-user checks combine
  a 16-byte vector with its 4-byte tail. Data projections do not reproduce
  the full callers, allocator behavior or panic callbacks.

## Dispatch projections

[dispatch.rs](dispatch.rs) uses the integrated Tif enum, a four-outcome maker
enum and typed vector pushes. Role names follow the [matching evidence](../RE-006-node115-match-tif-cancel/).
Status records have 32-byte stride and tag 2 at offset 28. The other records
have 40-byte stride and tag 10 or 9 at offset 32. These observed offsets are
consistent with the Rust layout used here. The exact original types and
selection of the maker outcome remain inferred.

[dispatch.py](dispatch.py) identifies the two adjacent tables in each of
`0x23ebea0`, `0x23f0a80`, `0x5901dd0`, `0x5905cf0`, `0x5909b30` and
`0x590da50`. Eighteen LEA, MOVSXD, ADD and indirect jump sequences establish
the bases. The five-cell tables start at `0x5ec788`, `0x5ec7ac`, `0x936ecc`,
`0x936ef0`, `0x936f14` and `0x936f38`. Four-cell tables follow each at +20.

The model uses basic-block sections so the linker can place each Rust arm.
Source roles are recovered from actual helper calls, immediate stores and
the return path. The target placements come from code before reading table
words. The two crossing predicates branch with opposite sense, rejection
paths form +8 and +6, and the GTC path clears the continuation flag.
The maker paths copy the id and owner, write the three observed tags, then
share an owner-id append. Skip enters at the subsequent comparison, including
its direct input reload. An initial placement immediately after the length
store failed at `0x5ec79c` cell 3. It included `0x23ed8e4`, a five-byte
restore of the id register used by the append. The comparison's own load
starts at `0x23ed8e9`. The revised dependency check applies across all six
copies and retains the counterexample in the log.

GNU ld links the actual complete PC32 sections at these placements. Only
the table bytes are taken from the resulting ELF. Allocation symbols in
unused code may remain unresolved. No table cell refers to one. A separate
RELA calculation must agree for all 54 cells. These 216 bytes are conditional
on the independently identified code layout. This does not reproduce the
target text layout, provide an executable model or claim full insert-loop parity.

## Reproduce

Use a Linux x86-64 machine with rustc and Cargo 1.95.0, GNU ld 2.42,
Python 3.12, iced-x86 1.21.0, standard native build tools and an offline Cargo
cache for the existing lockfiles. The primary Rust sources are pinned to
`7f21f18d2f99514a8d8d5c84635931ecb883bada`. The extension harness and unit
partition patch are pinned to `4a1a77dadc0cb11790c5c8bbf0b617ab58c0797d`.
Use a checkout with these commits and the inventory commits in local Git.
Run from the repository root. Quick checks read the captured file statically.

```bash
p=research/work-items/RE-006-i3915-rodata
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
python3 -B "$p/validate.py"
```

For the complete replay use a fresh directory below `work` with space for
the archived sources and two approximately 15 GiB object trees. The builds
use the checked-in manifests, lockfiles and Rust models. The patch and field
corrections affect disposable copies under the isolated build roots.

```bash
set -euo pipefail
p=research/work-items/RE-006-i3915-rodata
mkdir -p work
w=$(mktemp -d "$PWD/work/re006-rodata.XXXXXX")
b=7f21f18d2f99514a8d8d5c84635931ecb883bada
e=4a1a77dadc0cb11790c5c8bbf0b617ab58c0797d
python3 -B "$p/selection.py" "$w/prior.json"
mkdir -p "$w/root" "$w/root/artifacts/node/115" "$w/root/work"
git archive "$b" src tools provenance research/work-items | tar -x -C "$w/root"
git archive "$e" research/work-items/RE-010-i3919-exchange-state-readers/harness | tar -x -C "$w/root"
git show "$e:research/work-items/RE-005-node115-serialization-unit-partitions/state.patch" > "$w/state.patch"
cp -R "$p" "$w/root/$p"
mkdir -p "$w/root/research/data-windows"
cp research/data-windows/ob-rodata.json "$w/root/research/data-windows/"
cp artifacts/node/115/hl-node "$w/root/artifacts/node/115/"
cd "$w/root"
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 PARTITION_PATCH="$w/state.patch"
for x in a b
do
    out="$w/root/work/$x"
    bash "$p/build.sh" "$out"
    for stage in direct writers readers
    do
        bash "$p/extra.sh" "$out" "$stage"
    done
    bash "$p/fixed.sh" "$out"
    bash "$p/supplement.sh" "$out"
    bash "$p/dispatch.sh" "$out"
done
python3 -Bu "$p/compare.py" work/a work/b --prior "$w/prior.json"
python3 -B "$p/validate.py"
```

The recorded run assembled the first build in stages after an offline cache miss
and used a clean second build. The supplement ran separately for both roots
with the same sources exposed through a scratch overlay. Only its optimized
crate objects are consumed. Two synthetic Rust dispatch tests run in each tree.
No captured node or visor execution, network activity or chain state is used.
The comparison command with `--write` generates the four outputs only after both
trees agree. Repeating without it checks all four files byte for byte.

## Controls and remaining work

Unchanged inputs for the five TWAP and two Trigger readers yield code matches
with wrong names. Their labels transpose n and t or encode i where the target
uses m. [fixed.sh](fixed.sh) stages the corrections using the
[TWAP reader](../RE-006-node115-twap-state-reader-196e3a0/) and sibling book
model. The two original builds remain required negatives. The corrected
models contribute the windows at `0x458360`, `0x7c1a51` and `0x7c32ac`.
The seven failed pairings and all differing one-byte references are retained.

The check rejected 1,653 data bit flips, 1,236 size changes, 1,556 shifted
case destinations and 168 wrong dispatch arm placements. All 595 altered
instruction displacements moved the decoded operand as expected. Seven
neighbor shifts still give identical bytes. Their ambiguity is recorded.

The 86 uncovered LEAs and one direct load remain in [sites.tsv](sites.tsv).
Even a reviewed consumer can share a helper with another component. For example,
the [PriorityGasPaid reader](../RE-001-node115-state-rmp-readers/) and copies
at `0x3094130` and `0x4b1e100` require an ownership check before attributing
their switch tables. The next bounded question is whether the additional
reader and writer configurations reproduce the new references, beginning
with the eight-byte load from `0x458cd0` at `0x5182a0e`.

# RE-009 · #3910 · Storage compiler relocations on Linux node #115

**Question.** Which compiler operands produced each registered Storage
comparison, including entries already recorded as equal after placement?
Can the earlier empirical fields be predicted with their own code withheld?

The pinned x86-64 ELF has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [static replay](offline.log) accounts for 3,268 four-byte compiler operands
across 143 disjoint first-party windows. Applying the recorded bindings
reproduces all 116,420 bytes with zero masked bytes in the final comparison.
All 17 originally empirical fields have **retrospective** support. Some
placements still rely on compilation order, duplicate selection or exclusion.
The audit adds no registered spans, ownership changes or completion credit.

## Scope and replay

From the repository root with the pinned ELF at `artifacts/node/115/hl-node`,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33, run

```sh
p=research/work-items/RE-009-i3910-relocation-review
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/solver-inputs.sha256"
python3 -B "$p/predict.py"
python3 -B "$p/verify.py" --registry
```

Use `shasum -a 256` on hosts without `sha256sum`. Run without Python's
optimization flag. Omitting `--registry` keeps the exact frozen comparisons
when the index later changes. Both modes recheck all 223 [evidence inputs](inputs.json)
and compare the regenerated reports byte for byte. The two scripts use
`--record` only to write a new report inside this directory.

The live check used checkout `ff4f64cdc1ce52546e824625647824f2a264e3a4`
with the Storage work in progress, including the [snapshot reference](../RE-009-i3910-snapshot-reference/).
The scope is every `target=node115`, `component=storage` row with no true
`dependency` flag, across the inline registry and all listed shards. In
ascending start order, compact JSON of the `[row, registry_path]` pairs
with sorted keys hashes to
`b29f1bf1fb0927ccb8d20e3caef8a94ab2abc06b1257c01d73b2d192c748816b`.
This selection inherits the registered ownership, including copies.
It says nothing about the number or boundaries of unregistered functions.

* [inputs.json](inputs.json) binds IDs, bounds, hashes, compiler sections,
  field records and placement sources. Paths prefixed with `@/` are local
  to this packet. A file and a key/index array select an exact JSON value.
  The registered `source` is used for comparison after placement.
* [windows.json](windows.json) gives each interval, compiler and placed
  digests, byte and instruction counts, internal transfers, corrections,
  duplicate labels and swap controls. [fields.jsonl](fields.jsonl) has one
  row per original code operand. Join `window` to `start`. Offsets and
  signed addends are decimal. Virtual addresses are hex. A text `final`
  is an FDE start and `fde` lists its checked end.
* [summary.json](summary.json) totals the audit. [predictions.json](predictions.json)
  retains the extra disjoint witnesses. The latter are distinguished by
  `replayed` in the field rows. `basis` always describes the earlier placement.

## Operand accounting

[Provenance](provenance.py) starts with unlinked compiler bytes and
nonoverlapping fields whose original four bytes are zero. It resolves
prior records expressed as a symbol base, effective address, referent
or symbol plus addend. For a field at byte offset `i`, `P = start + i`.
Write the signed little-endian value `S + A - P`, where `S` is a code or
data base, a PLT stub or a GOT slot. The decoded effective address must
be `S + A + 4`. Addends vary from −4 through 1,956. Using the effective
address as the base would lose state and interior offsets.

[Verification](verify.py) compares the result with both the registered
candidate and #115. All 143 intervals have exactly one matching FDE start
and end. The original and target instruction boundaries agree at all
25,901 instructions. The unlinked bodies agree at 104,409 positions,
including **103,348 of 103,348** bytes outside compiler fields. Placement
accounts for the remaining 12,011 unequal bytes. The two tracker-name
helpers and six copies have no compiler fields. The replay also checks
4,852 additional recorded address and reference columns.

| Original x86-64 RELA kind | Fields | Decoded destination |
|---|---:|---|
| PC32 (2) | 793 | 107 text, 250 rodata, 144 data, 292 data.rel.ro |
| PLT32 (4) | 943 | 765 direct text, 178 PLT entries |
| GOTPCREL (9) | 1,532 | 1,418 RELATIVE and 114 GLOB_DAT pointers |

Every PLT destination is an `ff 25` stub backed by JUMP_SLOT for
`_Unwind_Resume`. The GLOB_DAT imports are 91 `memcpy`, 11 `bcmp`, nine
`close` and three `memcmp`. RELATIVE slots lead to 1,405 code and 13 data
references. In total there are 2,277 text references, each at a unique
FDE entry, 699 data references and 292 imports. Counts include repeats.
A checked section and address alone cannot identify the original Rust type.

The other transfers comprise 2,142 rel8 branches, 1,340 local rel32
branches and four assembler-resolved recursive calls. At `0x2ee7a10` and
`0x3d8fc80` the original nine-field record has local calls at +97 and +209.
An [alternate compilation](../RE-009-i3910-snapshot-reference/compiler.json)
emits eleven fields. Resolving just its two self references reproduces
the original unlinked body, and resolving all eleven reproduces the
placed record. The separate `0x277fc00` body already emits eleven fields.
These alternate forms add no operands to the primary count.

Capstone 5.0.7 reports a two-byte displacement width on 22 prefixed
`66 0f 6f` or `66 0f 74` instructions. The decoder checks the RIP-relative
ModRM, the offset of the last four bytes and their signed value against
the decoded operand. Other unexpected widths fail.

## Restoring compiler provenance

For 30 prior raw-equality windows the retained 530 records described
`S + A` without preserving each addend. The registry before `bbba20debb`
provided the original pointers, now recorded in `earlier` and `companion`.
Eighteen point to their own unlinked object exports and twelve to a peer
with the same unlinked bytes. The replay checks body equality, field
offsets and kinds before taking the addends. A peer supplies evidence for
a compiler shape, with weaker evidence for the identity of a particular
copy. Another 36 rows recover 806 labels from companion references or
bindings. Seventeen of those rows also check their wave-four inputs.
Some original exports preserve role names or normalized symbols only.

Four historical slices in
[pre_promotion.json](../RE-009-node115-agy-storage-relocation-fields/pre_promotion.json)
no longer hash to the specified bodies. The replay checks those failures,
then uses the current unlinked probes at `0x277fc00` from
[record-unwind](../RE-009-i3910-record-unwind/), `0x2c7f720` and
`0x51b2d90` from [point-placement](../RE-009-i3910-point-placement/),
and `0x422ebf0` from [restore-placement](../RE-009-i3910-restore-placement/).
The old exports and registry rows remain untouched.

Fresh ET_REL extractions cover 19 primary windows and 292 fields.
[Capture](capture.py) checks object class, symbol and section, code size
and raw fields. The two logic exports also check the original compiler
section digests and byte offsets. Old disagreements survive in each
affected field's `correction` record.

| Compiler export | Primary windows | Fields | Additional check |
|---|---:|---:|---|
| [pair](pair.json) | 2 | 34 | Original post-ThinLTO addends for both directory owners |
| [shell](shell.json) | 4 | 114 | File helpers and shell wait, including rodata sections |
| [storage-abci](storage-abci.json) | 5 | 40 | Earlier logic census |
| [db-cgu](db-cgu.json) | 3 | 84 | Also contains the superseded reader display as a control |
| [display](display.json) | 1 | 16 | Current reader display, dispatch arms and five templates |
| [literals](literals.json) | 4 | 4 | Two same-length placeholder controls |

* Nine old records at `0x16928b0`, `0x16929b0`, `0x1692ab0`, `0x1692bf0`,
  `0x1692ff0`, `0x16940b0`, `0x1696b10`, `0x44699c0` and `0x5a007c0`
  classified 54 GOTPCREL operands as PC32. Two more addends at
  `0x1692ff0` are +20 where the older report used −4. The replay keeps
  the old `S + A` invariant when splitting out the corrected base.
* The linked section addends for four operands at `0x57c42d0` and eight
  at `0x57c4420` differ from the ET_REL addends of −4. The linked
  records still match all offsets and all bytes outside those fields.
* At `0x2d4a4d0` and `0x5b093f0` the original compiler input used 22
  copies of `x`. Substituting [the real string](literal-control.json)
  `struct EvmArchiveBlock` preserves every instruction and matches the
  pointed-to bytes. The placeholder fails the latter check. Similarly,
  the superseded display body reproduces the code shape while its +115
  and +277 template strings disagree. The current display passes all five.

## Which placements remain conditional?

The earlier records supply 2,718 ordinary placements, 530 placements
with explicit solver rules, three retained wrapper assignments and
17 empirical fields. Of the 530, 321 use content, 106 siblings, 78
proximity, eight nearby references, eleven witnesses, four sole choices
and two unanimous choices. This replay tests arithmetic and destination
consistency for all of them. It does not independently rederive every
solver decision. Proximity and retained wrappers remain assumptions.

[Predict](predict.py) revisits 32 fields, including all 17 empirical
cases, in two copies with all three subject code ranges overwritten,
first with zero and then with `0xcc`. The marker reader keeps the other
eight original exclusions. The constructor reader additionally withholds
its FDE and LSDA. Both sets of projected bases agree. The subject
addresses, sizes, compiled shapes and earlier research hypotheses were
known when formulating this test.

### Argument summary at 0x1696780

All three formerly empirical references (+14, +98 and +117) use
`S = 0x64f01c0`. The first and last select the state at +24. The getter
at `0x1560a40` and checkpoint at `0x1692ff0` independently agree on the
data pointer at +8, length at +16, state, cell, Once callbacks and
source location. The initializer is `0x1568de0`. The earlier
`BUILD_MODE` spelling refers here to the
[argument summary](../../../src/node115-base/src/build_mode.rs)
`ARGUMENTS: LazyLock<String>`. The mode enum is a separate value.
The other eleven operands retain their earlier assignments.

### Reader display at 0x16940b0

The unique five-arm signed dispatch table is at `0x47b390`. All five
template byte strings and the GOT slot for `fmt::write` agree. The five
older empirical callback fields use the following conditional inference.

| Offset | Destination | Evidence |
|---|---|---|
| +42, +258 | 0x1699b10 | Unsigned decimal, digit-pair table, integral padding |
| +96 | 0x1696d50 | String shared by directory and restore |
| +150 | 0x1695cd0 | Join error Debug adapter |
| +204 | 0x1698d10 | Other String padding adapter for the database case |

The [bounded scan](../RE-009-i3910-db-markers/bindings.py) finds one
candidate without a visible external user among 3 Join, 11 decimal and
18 String candidates respectively. The scan considers dynamic references
and selected direct transfers and RIP-relative forms in indexed code.
Treating that one candidate as externally used breaks selection. An
unseen use could do the same. The two String adapters forward to the
same padding function. Swapping their roles changes only bytes 96, 97,
204 and 205. The [current source](../../../src/node115-db/archive-block/async_reader.rs)
uses one compiler symbol for both String cases. The
[typed probe](../RE-009-i3910-db-markers/readers.rs) uses a separate
`RocksError` wrapper and produces two symbols with the same instruction
shape. These tests cannot establish the original payload type.

### Archive constructor at 0x5b57a00

All thirteen operands were projected, nine formerly empirical. Six
disjoint routers supply common slots including daily and hourly writers.
An independent owner of the other receipt literal leaves `0x93ed59`
by exclusion. Tree width selects the blocks release twice. Two distinct
model assumptions remain for the equal-width routes.

* The [constructor-free builds](../RE-009-i3910-constructor-proof/)
  give +39 → `0x57c58d0` for transactions and +60 → `0x57c6110` for
  block numbers in three projections. A simultaneous root-label swap
  preserves the target text spacing and unwind translations while
  violating the compiler root labels. The disjoint graph alone admits
  both assignments. The conclusion depends on retaining symbol order.
* The [writer ordering test](../RE-009-i3910-constructor-order/) uses
  28 releases across eight other writer groups to infer +280 →
  `0x5b27940` for block numbers and +295 → `0x5b0d4b0` for transactions.
  This relation is empirical. Swapping the opening pair changes four
  bytes and swapping the release pair changes six.

### Repeated labels and independent models

Ten repeated-label groups in nine windows need multiple symbol bases.
One is the String pair and two are the opener and release pairs. Six
router copies in [shard placement](../RE-009-i3910-shard-placement/)
reuse a source-location label at +174, +822 and +892. The
[alternate object](../RE-009-i3910-router-reference/compiler.json)
retains referent indices 2, 15 and 2 for the locations at `0x63fe278`,
`0x6411248` and `0x63fe278`.

The last case is `0x38c2e00`. A [fresh snapshot object](snapshot.json)
reproduces the 1,073-byte unlinked body and all 25 field triples.
The old stem `.data.rel.ro..Lanon` merged +994 and +1001. The first
points to the 40-byte Once vtable at `0x63fe250` with callbacks
`0x1568980` and `0x155fd80`. The second points to the 24-byte source
location at `0x63fe278`, line 219 column 20 in `std/src/sync/once.rs`.
Their bytes, data relocation offsets, dynamic referents and path agree.
The original erased suffixes remain unknown.

All nine alternate models preserve code and field triples while
distinguishing the conflicting bases. This establishes compatible
compiler representations. A single link of the older aliasing objects
cannot be inferred from these per-occurrence placements.

## Controls, builds and limitations

The [offline run](offline.log) rejects a truncation and opcode change per
window, a bit flip at every placed byte, and a shifted offset, wrong
kind, wrong base and omitted operand for each field. It also rejects
1,532 misaligned slots, one corrupted dynamic entry of each observed
kind, and the three swaps above. The strict live and frozen replays
produce identical report hashes.

Optional compiler reproduction on Linux x86-64 with Rust 1.95.0,
GCC 13, libclang 18 and the repository's vendored dependencies uses

```sh
p=research/work-items/RE-009-i3910-relocation-review
nice -n 18 bash "$p/rebuild.sh" work/storage-relocation
nice -n 18 bash "$p/snapshot.sh" work/storage-relocation
```

Each run uses a fresh subdirectory. The logged builds used one CPU
and one Cargo job on an existing Boat machine. No captured program or
compiled probe was run. The [build log](build.log) retains initial
lock and missing-file failures, the private lock diff and a clean replay.
The older hub lock predates the additional shlex 1.3.0 dependency.
Only the private copy is refreshed offline. Its resulting lock digest is
checked before the locked build. [Source inputs](source-inputs.sha256)
pin the selected source units and harnesses for that replay.

All 22 compared compiler sections, including the three controls, match
across directories in code, field triples and normalized names with
the alias partition preserved. Exact field labels agree in 18 cases
and whole containing object hashes in 16. [Comparison](compare_captures.py)
removes crate, LLVM and anonymous-name hash suffixes for this build
comparison only. The original exports retain their raw labels.

The [snapshot log](snapshot.log) records a locked-build failure with
stale cached dependencies, followed by two successful locked builds
using the original [source inputs](snapshot-inputs.sha256). To retain all
28 digests, `snapshot.sh` stages the historical checkpoint-table source
with [the before/after check](../RE-009-i3910-checkpoint-table/README.md).
It never replaces the production reader in the checkout. The
[complete diagnostics](snapshot-build.log.gz) preserve compiler warnings.
Logs replace the private scratch prefix and strip trailing whitespace.

These are static checks of reconstructed object exports, addresses and
selected data anchors. They do not recover the original build graph,
all Rust types, a unique global link, the behavior of all reachable
callees or a complete Storage implementation. The most useful remaining
evidence would be independent typed callers that distinguish the two
archive openers and the reader adapters without relying on layout or
the absence of visible references.

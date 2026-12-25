# RE-009 / #3910 · Storage path projections, vector growth and MessagePack diagnostics

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static artifact analysis and offline Rust compilation. Only the new vendored
marker fixture ran. No captured code, generated harness driver, external
service or persistent node state was used.

## Scope and results

The two path projections are Node Runtime's existing `rust-alloc` entries.
The remaining three entries belong to Foundation under `rust-alloc` and
`rust-core`. [previous.json](previous.json) keeps their exact identities
and earlier candidates. The independent link adds **342 matching bytes**
across five existing owners. All 90 compiler fields are placed with zero
remaining masks. The proposals add no new code interval.

| #115 start | Rust function or inferred role | Bytes | Previous raw equal | Placed equal | Fields | Gain |
|---|---|---:|---:|---:|---:|---:|
| `0x153f470` | Directory vector | 832 | 761 | 832 | 18 | 71 |
| `0x1540a40` | Non-directory vector | 832 | 760 | 832 | 18 | 72 |
| `0x5963570` | Growth for a 1,000-byte element | 100 | 96 | 100 | 2 | 4 |
| `0x2304910` | Nested vector destructor | 128 | 120 | 128 | 2 | 8 |
| `0x5c3e4f0` | `<&rmp::Marker as Debug>::fmt` | 1,478 | 1,291 | 1,478 | 50 | 187 |
| **Total** | | **3,370** | **3,028** | **3,370** | **90** | **342** |

All five unlinked compiler templates reproduce their registered sources
exactly. All 3,010 bytes outside the prior masks already matched.
[comparison.json](comparison.json) retains per-window source offsets, raw
differences and the previous and new verdicts. [placed.bin](placed.bin)
contains only complete compiler bodies with predicted fields.

## Independent inputs

[build.sh](build.sh) builds the existing
[time-lock projection harness](../RE-012-node115-node-time-lock-directory/projections/)
with its locked dependencies. It compiles the C allocator bindings without
linking a native library, as in the
[original rematch](../RE-002-node115-harness-rematch-05/). The Rust allocator
references are validated against separate linked jemalloc evidence.
Rustc 1.95.0 with LLVM 22.1.2 and overflow checks produces the base objects.
Late loop rotation changes the two 800-byte vectors to 832 bytes. The
[existing cleanup passes](../RE-012-node115-node-time-lock-directory/projection-cleanup/)
keep those parents intact while changing the iterator from 917 to 958
bytes and the vector drops from 120 to 124 bytes.

[probe.rs](probe.rs) retains the vendored rmp 0.8.15 marker formatter,
a nested vector destructor and multiple real deque specializations.
A single element size allowed a shortened growth function of 38 bytes.
Two same-alignment layouts still yielded 43 bytes. Retaining several
alignments and `try_reserve` produces an unspecialized 233-byte
`finish_grow` and six 100-byte growth bodies. Their only layout differences
are the alignment and stride immediates. The 8-byte alignment and
1,000-byte stride agree with the [archive scan](../RE-009-i3910-archive-scan/).
The row types are layout representatives. This does not uniquely identify
the source element types of either vector.

[objects.py](objects.py) reads only compiler ET_REL sections. It requires
whole functions, zero four-byte RELA placeholders, real symbol edges and
the complete exception bytes. It follows full mangled identities before
removing compiler hash suffixes for display. [objects.log](objects.log)
lists the selected objects and their digests.

## How the locations are determined

[outside.py](outside.py) withholds all five aligned code ranges, five
index rows, five FDEs, two exception tables and the 900-byte relative
switch table together. It obtains the omitted index positions from the
preceding visible extents and uses each compiler FDE size and flanking
frame records to locate the frame gaps. Two distinct fills give an
identical [prediction](prediction.json). A third view checks forbidden
reads and corrupts independent evidence. The original registry, prior
destination records, direct classifier and held-out bytes enter the
comparison only after prediction. All 90 relocations use the signed
PC-relative value `S + A − P` with addend −4.

### Path projections

The outside scans at `0x4468e30`, `0x595b520`, `0x38c40f0` and `0x5a69e60`
identify the directory and non-directory roles through the two distinct
wrapper slots, following [files34](../RE-009-i3910-files34/). The compiler
wrappers have identical 203-byte templates. Following their actual +169
references identifies the 274-byte collectors and the +67 edges to the
two withheld vectors. The alternate `SpecFromIterNested` function matches
the non-directory template but neither collector calls its symbol.
[The alias](nested.json) is retained outside the five-row result.

The compiler uses `test 1` for directories and `cmp 1` for non-directories.
Both predicates inspect byte 24 in two places. Swapping the functions
changes offsets 104, 105, 464 and 465. Both drain the input pair tree
through `0x153b6d0`. This 958-byte code match is unique and the separate
drop at `0x1537df0` independently uses it twice. A unique 892-byte pair
builder selects `0x14cac50` among 35 matching reserve routines. The two
outside collectors in the same four-member family expose their inner
vectors at `0x153f7b0` and `0x153fe90`. Both call the selected reserve
and the same inner drop `0x1539340`. The enclosing sets instead use
`0x15bf2c0`. There are 70 identical drop templates. The prediction assumes
the observed split between inner and outer roles holds for the two
withheld members.

### Archive growth and cleanup

The range scan at `0x2698000` calls the hidden grow function through
slot `0x64e61a8` at `0x26983c8`. The two flanking growth specializations
agree on `0x5963650`. This is also the full 233-byte implementation after
the neighboring grow functions. Across 176 visible 100-byte growth
specializations, all 130 complete consecutive triples pass a leave-one-out
test of the bracketing rule. They use 24 finish destinations including
two other code shapes. The rule is an empirical observation for this
image. There are 37 possible implementations by isolated body alone.

Three calls in the unwind path of `0x231eb90` and one in `0x22c3850`
reach the 128-byte nested drop. Both compiler fields independently use
the same allocator slot as 14 other matching functions. The 48-byte
outer elements have inner storage with a 16-byte stride. The earlier
AccessList candidate remains nested beneath the current prior. Its
non-relocation mismatches at +28 and +74 are explicitly rejected.

### MessagePack marker formatter

The archive readers at `0x26985d0`, `0x2698760` and `0x2698b20` are among
12 outside loads of slot `0x64e0a40`. The referenced diagnostic formatter
at `0x5c3ee30` takes the address of `0x5c3e4f0` at `0x5c3eec8`. Its own
jump table starts at `0x944260`. The compiler's 225-cell marker table fits
exactly between an exterior Once-state diagnostic and that address.
[predict.py](predict.py) generates every cell from the arm and its new
base `0x943edc`. All 900 bytes match after reveal. Existing ownership of
the table and the 48-byte PadAdapter at `0x64078f8` is retained.

* The two adjacent visible jump tables lead to the next 139-byte block
  at `0x944298`. Exactly one complete segmentation uses each of the 29
  unmerged variant labels once. The order of FixNeg in the node pool
  differs from the Rust input. The solver allows that permutation.
* For the remaining eight labels, lld groups equal-width SHF_MERGE
  sections. Two or more unique strings anchor each width. The shortest
  aligned 4-byte pool occupies 812 bytes against 5,376,712 for the next
  choice. The corresponding 8-byte spans are 3,744 and 50,296. This is
  a layout inference. All competing pools are retained.
* The signed callback at `0x5c3eac0` is unique. The unsigned one has
  23 possibilities. The compiler puts it immediately after the signed
  callback in the same object. Adjacent visible code and FDEs agree on
  `0x5c3ec00`. Three method shapes select one PadAdapter despite 83
  isolated `write_fmt` copies. The tuple punctuation is shared with
  483 distinct exterior callers. Their 486 closing-parenthesis loads
  agree on a single location.
* [markers.tsv](markers.tsv) contains the compact and pretty displays of
  all 256 wire bytes from [cases.rs](cases.rs). They round-trip through
  the vendored implementation. The static check compares each resolved
  operand with its actual variant label, tests the 37 discriminants and
  confirms the other 188 table cells lead to `ud2`. The table index is
  the discriminant after parsing. Positive and negative fixints and
  fixmaps, fixarrays and fixstrs carry payloads. This check does not run
  the captured formatter or prove all formatting options.

## Independent direct checks and controls

The base-only build lacked definitions for the allocator failure and
cleanup panic fields, leaving three per projection in [base-only.log](base-only.log).
Keeping the complete same-link alloc and core companion objects resolves
them. [references.py](references.py) runs the unchanged Storage
`verify.check` on the compiler groups. All 90 selected fields have equal
classes, including 30 code, 45 data, one table and 14 symbol fields.
[records.json](records.json) leaves ten allocator words and three
punctuation words zero under that checker's separate placement policy.
The independent predictor supplies those words before any direct
comparison. None of the direct checker's placements is an input.

[controls.json](controls.json) records 36 forbidden endpoints, 18 changed
outside fields, three missing vtable methods, 26,960 code bit flips,
580 metadata byte flips, 900 switch byte flips, 576 incorrect field
assignments and 108 bad direct referents including the nested alias.
[offline.log](offline.log) gives the comparison results.

## Unwind and ownership

All 40 index bytes, 380 FDE bytes, 160 aligned exception bytes and 24
call-site rows compare exactly. The marker's linked FDE loses four
trailing zero bytes. Only the two projection metadata sets are disjoint.

| Projection | Index, 8 B | FDE, 84 B | Logical LSDA, 77 B |
|---|---|---|---|
| Directories | `0xba36dc` | `0x104f514` | `0x179170` |
| Non-directories | `0xba3714` | `0x104f748` | `0x1792e4` |

[projection-unwind.bin](projection-unwind.bin) contains those six records
in row order, 338 bytes. Three padding bytes per LSDA are checked and
excluded from the proposal. [registry.log](registry.log) and
[policy.log](policy.log) cover the two local candidate commits and the
working tree, including the inline owner of `0x2304910`. The policy
test rejects 67 extent, owner, digest, collision and prior changes.

## Reproduction

From the repository root with pyelftools, capstone and the dependencies
of the existing reference checker installed, run

```sh
p=research/work-items/RE-009-i3910-grow39
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
python3 -B "$p/proposal.py" code
python3 -B "$p/proposal.py" data
```

The last two commands print proposals without editing any registry.
If the two original commits are present locally, rerun their overlap
checks with lazy Git fetching disabled by the script.

```sh
python3 -B "$p/scan.py" 033adbcff892e50f49935dc2e744d6922a7ad80b 49bd592fdcd0d9d4d4c80d981ad292c909b182c2
```

`bash "$p/replay.sh" --rebuild` also requires Linux x86-64, rustc 1.95.0,
its bundled rust-lld, GNU nm and the offline crates for the locked
projection graph. The one-core Linux runs in [build.log](build.log) and
[rebuild.log](rebuild.log) used independent scratch directories. The
second rebuilt the inputs from the files pinned in BUILD.sha256.
Compiler records, direct groups, negative alias and fixture output were
compared independently from both builds. Scratch prefixes are shortened
in compiler logs. No full-node, runtime, or milestone claim is made.

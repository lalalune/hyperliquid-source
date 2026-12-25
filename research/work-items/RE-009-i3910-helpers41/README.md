# RE-009 #3910 — sixteen Foundation helpers reached from Storage

Only Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[The replay](replay.log) raises raw agreement from **2,973 to 3,207 of
3,207 bytes**, a gain of 234. The original candidates qualified with 64
relocation masks. All sixteen now agree with zero masks. Every extent stays
in its original Foundation dependency. This adds no bytes to the denominator,
no first-party code, no data windows and no new milestone credit.

| Root | Compiler role | Before | After | Fields placed | Old masks |
|---|---|---:|---:|---:|---:|
| `0x14cd240` | anyhow Debug | 2 | 6 | 1 | 1 |
| `0x152d390` | driftsort dispatch | 259 | 287 | 7 | 7 |
| `0x21dc080` | MapDeserializer drop | 55 | 74 | 5 | 5 |
| `0x2305a10` | tagged owner drop | 179 | 199 | 6 | 6 |
| `0x2632950` | bool deserialize | 83 | 95 | 3 | 3 |
| `0x2717070` | byte buffer field visitor | 519 | 527 | 2 | 2 |
| `0x2778e10` | in-place drop guard | 131 | 143 | 4 | 4 |
| `0x2b2cf40` | Tokio dealloc | 52 | 68 | 4 | 4 |
| `0x2b2ea10` | Tokio shutdown | 168 | 200 | 9 | 9 |
| `0x2e4bb60` | LinkedList drop | 237 | 241 | 1 | 1 |
| `0x3901200` | BTreeMap insert | 406 | 418 | 3 | 3 |
| `0x3f46e70` | anyhow Debug | 2 | 6 | 1 | 1 |
| `0x43c59d0` | ruint dispatch | 38 | 46 | 2 | 2 |
| `0x43ccd70` | OnceCell initialize | 67 | 71 | 2 | 1 |
| `0x457c3f0` | Arc slow drop | 101 | 121 | 5 | 5 |
| `0x4c225d0` | rmp-serde any_num | 674 | 705 | 11 | 10 |

[Previous rows](previous.json) preserve ten shards as of
`871fd3dda2e3c7fa4a7c16c08923ede82356c4b7`, including older failed and
partially linked candidates. [Comparison](comparison.json) follows those
generations, gives predicted and observed field values, and indexes
[the placed compiler sections](placed.bin). The verifier disassembles the
19 [incoming instructions](callers.tsv), nine from Storage and ten from
dependencies, and resolves four [object slots](slots.tsv). These are frozen
subsets of the integration ledgers. Replaying after a registry refresh
requires only the image and pinned evidence.

## What this test can establish

This is a retrospective placement experiment. The addresses, extents,
prior labels and selected callers were known. Existing projects had already
examined some destinations. The [older guard probe](../RE-002-node115-rust-core-drop-glue/probe/main.rs)
even names `n115_277fc00`. [tokio39](../RE-009-i3910-tokio39/README.md)
previously used shutdown as evidence for other Tokio callees. The [loaded
tables analysis](../RE-009-node115-loaded-evm-tables/README.md) mentions
the Arc target. The earlier numeric census documents its observed visitor
set. These disclosures limit any historical blindness claim. The new
placement rules below derive their decisions from separate evidence.

[The original pilot](pilot.json) recorded 66 destination choices before
scoring the batch. [Its first score](pilot.log) was 3,193 of 3,207, with all
66 fields correct. The first extraction followed the LinkedList row to its
oldest, already rejected, candidate. Fourteen other bytes disagreed. The
current row's unlinked `4-plain` layout was available in the same baseline.
[The new reader probe](reader.rs) reproduces it with a 48-byte element and
nested 16-byte stride. The earlier 24-byte layout remains a 227/241 negative
after placing the same allocator. The source correction happened after
the initial score. The destinations never changed.

[The static view](blind.py) parses the authenticated image to erase all
sixteen text ranges, their FDEs, unwind-index entries and aligned LSDAs.
It removes their decoded FDE entries and clears the frame cache before
search. [Prediction](predict.py) uses unlinked [compiler sections](inputs.json)
and the [fresh Rust object projection](objects.json). Both zero and `0xcc`
fills give the same [prediction and witness sets](prediction.json) and the
original pilot hash. [Verification](verify.py) then reads the historical
relocation ledgers, checks the old placements and unmasks the evidence for
comparison. No existing linked section supplies a new root. Each field starts
at four zero bytes and receives its signed x86-64 PC-relative displacement
from the selected destination, relocation addend `-4` and field address.
The algorithm models link placement, including GOT, PLT and data references.
No complete node relink follows from these results.

## How the choices were made

[The role checks](families.py) use complete disjoint FDEs, the local
relocation lists of the compiled helpers, incoming references and data
structures. The following observations distinguish the plausible choices.

* **Rust dispatch and collections.** The six-byte tail jump has 122 disjoint
  shape matches. An independently compiled 23-byte anyhow Display method
  identifies eight disjoint methods. Of the 46 matched table pairs, 27
  point to visible Debug bodies. All six distinct visible bodies use GOT
  `0x64dfc18`. The other 19 pairs point into the held set. For OnceCell all
  six visible initializers refer to a table with slot `+32` pointing 80
  bytes past the initializer start. The unique corresponding table is
  `0x6487df8`. Both String and byte-vector BTreeMap insert probes call a
  368-byte VacantEntry helper. Only `0x3706690` matches those helpers.
  The comparison import comes from ELF GLOB_DAT. The drops bracketing
  LinkedList and its one disjoint twin agree on `0x64df4a0`.
* **driftsort.** Nine visible neighbors address nine different inner sorts
  in a block of ten. `0x14f3640` is the unpaired member, with one surviving
  direct reference against two each for the rest. It shares the full shape
  of a visible dispatcher child. The fresh inner sort alone was one byte
  shorter, 1,888 versus 1,889. Of 70 possible 124-byte cleanups the nearest
  is `0x152c4d0`. Its caller `0x151bf30` has a `0xaaaa` reserve bound and
  reaches the formatter for `a string`, consistent with a 24-byte element.
  The nearby alternative goes with `0x6666` and `struct Ignore`. Both this
  alternative and the cleanup used by the outer sort callers fail here.
  The proximity choice is a layout inference.
* **Serde and ruint.** Caller `0x1fba100` selects the only shared Content
  destructor `0x21d8eb0`, iterator destructor `0x2823920` and invalid-type
  helper `0x21df140` from their respective shape sets. Four LEAs for
  `0x64278a8` precede calls to the latter by 15 field bytes. Its formatting
  method prints `a boolean`. The JSON error layout emits the exact bool and
  byte-buffer visitors. The MessagePack visitor differs in its result tag.
  The five local switch offsets for the four named Snapshot fields and
  default select only `0x5f45bc`. For the ruint dispatcher, each fresh
  `any_inner` body has three matches. Caller `0x3262b90` directly references
  just one in each set at fields `+766` and `+1086`.
* **Tagged drops.** Both projections step 200 bytes and use payload offsets
  8 and 32. Caller `0x22b6220` and another 194-byte owner use `0x277fc00`
  twice each. Its two nested calls select the recursive body `0x230af10`.
  Seven of eight disjoint owners sharing the same tagged arm call that
  inner body. The selected owner uses the inner body and the in-place guard
  uses the wrapper. Swapping them fails. The probes model drop roles
  separately. A single synthetic Value destructor shared by both functions
  in [the layout control](tag_pair.rs) cannot by itself explain the two
  distinct call destinations.
* **Tokio.** Slot offsets 16 and 48 in `0x6449510` identify the roots.
  Poll, join and abort all call the same 209-byte Cell drop `0x2ab7290`,
  independently reproduced by all three compiler layouts. Poll at
  `0x2b2be60` selects 547-byte cancel and 900-byte complete at fields
  `+188` and `+1179`. Abort and four nearby shutdown functions agree on the
  assertion, state.rs line 502, allocator and unwind suffix. The alternate
  typed, niche and buffer probes all emit these two roots, yet some inner
  functions differ. None of those probes supplies an exact 900-byte complete.
* **Arc.** The optional-prefix compiler control matches `0x5a8e530`. Its
  tail anchors nine disjoint 214-byte map drops. Only `0x392e540` lacks
  another visible direct user. The exact binding twin `0x38eee10` is used
  elsewhere and fails as a substitute. Both tagged owner and Arc retain the
  upstream `sdallocx` ABI model. Its binding is assigned the sized-deallocation
  role at GOT `0x64df4a0` resolving to `0x635de30`. This is explicit role
  mapping of an allocator model.
* **MessagePack.** The compiler's 33-way switch yields one aligned table,
  `0x90ce44`, also fitting between the adjacent tables. All 22 disjoint
  matching dispatchers have the same relative switch shape. Eight distinct
  visitor roles have 579–639 disjoint candidates each. For each role exactly
  one candidate has no surviving direct E8/E9 user inside another FDE.
  The verifier validates all 5,326 counted sites as instructions. The eight
  selections share one error path and `field identifier` formatter. Fields
  `+336` and `+658` share a visitor. The bracketing 699-byte functions agree
  on `0x6497718` for the short-buffer descriptor. The other 22 use a
  byte-equivalent descriptor at `0x64622f0`, which fails here. The small
  five-field Rust probe differs in seven bytes. The larger MIT census
  library emits the exact body. Missing direct users constrain this build
  only. Indirect reachability and arbitrary references outside FDEs remain
  outside that search.

## Unwind comparison and controls

Fresh compiler CIE content chooses the surviving class bracketing each
root. The preceding record's end determines FDE placement. The succeeding
record constrains the extent. Only `0x152d390` and `0x2778e10` drop four
trailing compiler DW_CFA_nop bytes. The first aligned address following
the prior LSDA is the prediction for every exception table. The Arc gap
also contains eight separate aligned tables spanning another 132 bytes.
They parse independently and receive no ownership. All sixteen raw FDEs
(884 bytes) and seven LSDAs (132 bytes) agree, including placed references.
They remain comparisons outside the text count.

[Controls](controls.json) reject 291 alternate placements, every one of
2,112 single-field bit flips and a low-bit change at each of 3,207 text
bytes. Exactly 2,048 field flips pass under the old masks. All 1,016 FDE
and LSDA low-bit changes alter the pinned digests. Type names, allocation
contents, inner function identity and the precise historical compilation
graph can remain ambiguous despite an exact root. No captured program ran.

## Replay

From the repository root with Python 3, Capstone 5 and the pinned node
artifact available locally, run the following commands.

```sh
p=research/work-items/RE-009-i3910-helpers41
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/INPUTS.sha256"
python3 -B "$p/predict.py"
python3 -B "$p/verify.py"
```

The [layout log](layout.log) pins both masked predictions. The optional
`--export DIRECTORY` and `--propose FILE` arguments write replay outputs
to private paths. No command edits the catalogue.

For fresh Rust compiler evidence, use Linux x86-64 rustc 1.95.0
(`59807616e`, LLVM 22.1.2). The two Cargo invocations select real locked
vendored libraries offline. Shell scripts keep unlinked post-ThinLTO ET_REL
objects with a linker callback and never execute a probe. Project code and
the new probes are MIT. Dependencies retain their upstream licenses.

```sh
p=research/work-items/RE-009-i3910-helpers41
d=$(mktemp -d)
bash "$p/compile.sh" "$d/units"
bash "$p/deps.sh" "$d/deps" serde
bash "$p/decode.sh" "$d/deps" "$d/readers"
bash "$p/number.sh" "$d/deps" "$d/numbers"
bash "$p/deps.sh" "$d/tdeps" tokio
bash "$p/task.sh" "$d/tdeps" "$d/tasks"
python3 -B "$p/capture.py" "$d"/{units,readers,tasks,numbers} --export "$d/fresh.json"
python3 -B "$p/crosscheck.py" "$d"/{units,readers,tasks,numbers}
```

[The object projection](objects.json) includes 54 compiler functions and
21 dissenting layouts. [Strict capture](capture.log) omits `--export`
to require the original full-object hashes, symbol spellings, section
indices and frame padding. [The second compilation](crosscheck.log) used
another Cargo checkout for std, reader and numeric builds and reused the
three original Tokio objects. Only 62 of 99 complete object hashes agreed.
[The separate comparison](crosscheck.py) retains entire unlinked body
hashes, relocation offsets, kinds, addends, switch targets and frame
contents. It compares multisets, disregards object and section numbering,
renumbers anonymous data references by first occurrence within a function,
strips compiler name disambiguators and removes an optional four-byte
terminal FDE padding group. No text bytes are normalized in that check.

The primary runs are [standard library](build.log), [reader](decode.log),
[numbers](number.log) and [tasks](task.log). [First reader source](first.rs)
and [its log](first.log) preserve the earlier MessagePack-only run before
adding JSON. The first [dependency log](deps.log) and [JSON addition](deps-json.log)
came from two sequential selections in the same directory. The final recipe
builds those selections together. [Task dependencies](tdeps.log) have a
separate directory. The second [Cargo](repeat-deps.log), [reader](repeat-decode.log)
and [numeric](repeat-number.log) logs retain the differing hashes. Workspace
prefixes in Cargo diagnostics are abbreviated to `/src`.

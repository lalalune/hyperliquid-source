# RE-009 #3910 · Fifteen Rust standard library dependencies of Storage

Static Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can disjoint evidence resolve the remaining 39 masked fields in fifteen
Foundation windows? Independent Rust 1.95.0 probes reproduced all fifteen
unlinked compiler sections and relocation layouts. Placing all 127 fields
raises raw equality from 5,811 to 5,947 of 5,947 bytes. All 156 formerly
masked bytes are compared directly. No ownership or interval changes.
No additional text, data, unwind, whole-ELF or component completion credit.

| Start | Inferred operation or layout | Prior equal | Final equal / extent | Fields | Prior masks | File offset |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `0x247e4e0` | B-tree drop, 56-byte key and 16-byte value | 845 | 849 / 849 | 6 | 1 | 0 |
| `0x25fa9c0` | Split string from the back on a char | 493 | 497 / 497 | 5 | 1 | 849 |
| `0x5a5d060` | Same split | 494 | 497 / 497 | 5 | 1 | 1346 |
| `0x5941120` | Debug wrapper for BookOrderKey | 284 | 296 / 296 | 8 | 3 | 1843 |
| `0x2386c70` | B-tree iterator, 8-byte key and zero-sized value | 463 | 471 / 471 | 4 | 2 | 2139 |
| `0x2389250` | B-tree iterator, 24-byte key and zero-sized value | 526 | 534 / 534 | 4 | 2 | 2610 |
| `0x2478fc0` | String to column family handle map cleanup | 247 | 255 / 255 | 4 | 2 | 3144 |
| `0x52474b0` | Same map cleanup | 247 | 255 / 255 | 4 | 2 | 3399 |
| `0x47795c0` | LazyLock backtrace cleanup | 300 | 316 / 316 | 12 | 6 | 3654 |
| `0x1692b80` | Once force closure, ten u64s | 98 | 102 / 102 | 3 | 1 | 3970 |
| `0x1692c30` | Once force closure, same layout | 98 | 102 / 102 | 3 | 1 | 4072 |
| `0x1715440` | LazyLock backtrace cleanup | 300 | 316 / 316 | 12 | 6 | 4174 |
| `0x3f80af0` | LazyLock backtrace cleanup | 292 | 316 / 316 | 12 | 6 | 4490 |
| `0x16fc520` | BufWriter file cleanup | 427 | 442 / 442 | 17 | 4 | 4806 |
| `0x1538460` | Command cleanup | 697 | 699 / 699 | 28 | 1 | 5248 |

The frozen [ledger subset](callers.tsv) has seven Storage branches and
24 dependency branches. Two further [Storage slots](slots.tsv) in
`0x6408970` point to the force closures. Every site is checked against
the ELF independently of regeneration of the integration ledger.
[Previous rows](previous.json) match `a75b51a99d25661bbe74bc854e1bbaf11841283f`.
Fourteen are unchanged since `49bd592fdcd0d9d4d4c80d981ad292c909b182c2`.
The last retains numeric37 and its older import-link candidate.
[Comparison](comparison.json) follows every generation of original masks
and source hashes back to the compiler output. File offsets refer to
[placed.bin](placed.bin). Field offsets below count from each function start.

## What was withheld

This is a retrospective link experiment. Addresses, extents, labels and
disjoint examples were known. Earlier projects exposed several matches and
alternatives. The [pilot](pilot.json) records the initial predictions,
with [the first score](pilot.log) retained. It used archived unlinked
sections and excluded all fifteen functions from searches. The final
replay also erases raw metadata and checks the original pilot hash before
reading older placed candidates. Fresh compiler runs, unwind checks,
CFI partitions and expanded negatives are subsequent corroboration.

[Inputs](inputs.json) supply unlinked sections and offsets. For placement
the reader takes the recorded compiler fields, including width, type and
addend. The digest-checked image is parsed to locate records for erasure.
[The search view](blind.py) removes all fifteen complete text regions,
FDEs, aligned LSDA records and unwind header rows together. Filling them
with zero and again with 0xcc must give the same [prediction](prediction.json)
and placed outputs. No search reads intact selected fields or earlier
placements. Disjoint peers must match all non-field bytes, instruction
reference offsets and normalized CFI. Each field starts with four zero
bytes, ELF type PC32, PLT32 or GOTPCREL and addend −4. Destination
plus addend minus the virtual address of the field gives the signed word.
Capstone checks all resulting destinations. Imported names and the
_Unwind_Resume PLT entry are checked against dynamic relocations.
Internal GOT bindings establish linked addresses. The probes do not
rebuild all code behind those addresses.

## Discriminating copies

[Role tests](families.py) retain disjoint peers and conflicting choices
in the prediction and [controls](controls.json).

* Both neighboring drop functions and four neighbors of each iterator
  agree on all references. The drop panic descriptor is navigate.rs
  600:48, the two iterator descriptors 534:47 and 161:36. The 8-byte and
  24-byte iterators both have two full disjoint matches. A zero-length
  u8 array reproduces the set iterator's zero-sized value layout.
* The 255-byte map drop calls dying_next twice. Rust ties +122 to
  rocksdb_column_family_handle_destroy. Its 938-byte helper matches
  `0x1694ab0`. The [wave 5 compiler archive](../RE-002-node115-rust-vendor-wave5-census/)
  at offset 175554 has another block ordering. Four full matches of
  this second version include both selected callees. A 368-byte leaf
  holds eleven 24-byte keys starting at +8 and eleven 8-byte handles at
  +272. The last value occupies +352, excluding a parent pointer there.
  Of two choices per local 600:48 descriptor with this leaf size, only
  `0x2441210` and `0x51df460` read the parent at zero. Calls on both sides
  and the CFI partitions agree. The same-size competitors `0x244be40`
  and `0x51e48d0` use the conflicting offset.
* Six matching SplitInternal bodies agree outside the pattern.rs 521:55
  field. Nine equivalent descriptors have seven visible RIP-relative LEAs
  including a variant at `0x5c96e80`. The two missing users take the two
  remaining descriptors in text order, consistent with all visible uses.
  Callers `0x25d3f20` and `0x59ffa30` both call at +866. Of 41 once.rs
  219:49 descriptors, `0x64089b0` alone has no visible LEA. The preceding
  and following 24-byte records have users in `0x16929b0` and `0x1692ca0`.
  Both closures take the same descriptor.
* For Debug, `0x50ee060` calls the 8-byte key iterator `0x51343f0` three
  times and the formatter four times. BookOrderKey(u64) and PriorityRate(u32)
  share a 296-byte unlinked body. The longer name fails it. An additional
  reference in the 299-byte BookOrderKey probe shifts each field by three
  bytes. Both probes use the same u64 formatter. Of two such peers the
  nearer `0x5940ce0` selects `0x937fde` and `0x5615db0`. The other uses
  `0x5ed6a2` and `0x24a6610`. Both primitives match the 421-byte compiler
  output. The 419-byte u32 form fails. Width, name and locality together
  are an inference.
* Three disjoint LazyLock drops use three of six 186-byte BacktraceFrame
  helpers. Place the three without remaining direct users in text order.
  Each choice also minimizes distance. Visible frame pairs use the same
  four call fields. The two preceding functions around each held root
  supply a unique location 24 bytes before its futex.rs 91:18 descriptor.
  The 36 descriptors and 36 copies of the 60-byte diagnostic pair in
  address order across 282 observed LEA pairs covering 34 different pairs.
  The [RPC cleanup](../RE-012-i3911-lz4-decoder/rpc-error-cleanup/)
  already names the `0x47795c0` references.
* The writer's peers identify the 206-byte std::io::Error cleanup and
  WriteZero descriptor. One of ten descriptors loses all visible uses.
  Among 77 matching helpers with 3,998 decoded direct references, the
  nearest caller `0x16fbe00` calls `0x16f33c0`. Only that helper shares
  the CFI partition. The closer helper `0x1704360` fails, a negative
  already documented by [buf36](../RE-009-i3910-buf36/).

### The last Command field

[Numeric37](../RE-009-i3910-numeric37/) exposed the correct wrapper during
its controls and left +580 unassigned after three counterexamples to a
between-address rule. The five scores and three counterexamples are
rechecked only after the current predictions. The Rust probe links the
Command +250 normal drain and the +8 call of its +580 boxed-vector wrapper
to the same function. A disjoint complete Command copy agrees at 27
fields but has a different wrapper at +580.

Among 26 matching wrappers, five share the drain `0x153deb0`. Four
258-byte disjoint carriers pair the normal and unwind roles at +105 and
+211. Only `0x1538ec0` uses that drain, selecting `0x1539990`. This
assumes local reuse of cleanup code. A separate test partitions same-CIE
FDEs on four extra DW_CFA_nop bytes emitted at some object ends. It finds
232 such markers. The interval after `0x1531260` through `0x155c250`
contains just this wrapper among the five. Missing padding cannot prove
an object boundary or shared compilation unit.

Across 22 disjoint wrapper call sites with a direct normal-drain call
and multiple choices for that drain, the partition test retains all
correct callees. Six sites still have two candidates. Of numeric37's
counterexamples, `0x4748500` is resolved and `0x5a81650` and `0x5a897e0`
remain ambiguous. No general wrapper placement rule is claimed.

## Unwind and limits

[Prediction](predict.py) rebuilds 1,132 bytes of FDEs and 262 bytes of
eight exception tables from fresh compiler frames. Same-CIE neighbors
give the FDE gaps and LSDA bounds. All 15 compiler CFA programs fit their
gaps without changing length. The code accounts for occasional extra
DW_CFA_nop bytes in disjoint peers. Existing linked CIE addresses come
from those peers. At `0x47795c0` a complete 20-byte exception record at
`0x34e518` precedes the actual table. Parsing that record and measuring
from the right both put the LSDA at `0x34e52c`. Starting 20 bytes earlier
fails. The [RPC unwind study](../RE-012-i3911-lz4-decoder/rpc-error-unwind/)
already identifies that table. The owner of the preceding record remains
open. Metadata is checked separately from the code score.

The search assumes local codegen grouping, reuse and sorted descriptor
placement. Visibility counts cover E8/E9 branches or RIP-relative LEAs
in other FDEs. They exclude indirect calls and uses outside those forms.
Every counted site is decoded and checked. Measured byte equality cannot
recover unique source types, prove the whole linker graph or validate
runtime behavior. The 221 rejected alternatives include wrong peer
assignments and specific role swaps. Controls also mutate the low bit
at every text position, all 32 bits of every field individually and the
low bit of each rebuilt FDE and LSDA byte. The old masks admit 1,248
of the field-bit mutations.

## Offline replay

Run from the repository root with Python 3.12 and Capstone 5.0.7.
The static check needs the imported node and archived inputs. The
optional proposal writes no registry files.

```sh
q=research/work-items/RE-009-i3910-sys40
scratch=$(mktemp -d)
(cd "$q" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$q/INPUTS.sha256"
nice -n 17 python3 -B "$q/verify.py" --propose "$scratch/replacements.json" > "$scratch/replay.log"
cmp "$q/replay.log" "$scratch/replay.log"
```

For fresh ET_REL inputs use Linux x86-64, rustc 1.95.0 (59807616e,
LLVM 22.1.2) and the installed GNU target. The compiler scripts use
ThinLTO, opt-level 3, checked overflow and a linker callback saving only
our post-LTO objects. The allocator and RocksDB probes use external
declarations. No probe or captured executable runs.

```sh
nice -n 17 bash "$q/mini.sh" "$scratch/mini" > "$scratch/compiler.log"
nice -n 17 bash "$q/layout.sh" "$scratch/layout" > "$scratch/layout.log"
python3 -B "$q/capture.py" "$scratch/mini" "$scratch/layout" > "$scratch/capture.log"
cmp "$q/capture.log" "$scratch/capture.log"
```

[Compiler](compiler.log) and [layout](layout.log) logs retain object
digests. Repeating both scripts into new directories reproduced both logs
and all 54 object digests. The initial focused build matched twelve
windows. Its iterators measured 439 and 502 bytes and its 849-byte map
drop differed in instruction order. With one library CGU the small
layout probe recovered the 534-byte iterator. Exercising drop, next,
next_back, keys, values and range together with two library CGUs recovered
all three. [objects.json](objects.json) retains the six variants and
selected compiler controls, including unsuccessful forms. [capture.log](capture.log)
records the comparison against the archived sections. [replay.log](replay.log)
records both fills and the final unmasked comparisons.

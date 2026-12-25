# RE-009 #3910 · Eight Foundation functions reached from Storage

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF input only. Addresses are virtual. Offsets below refer to
four-byte fields from the function start unless marked as instruction offsets.

## Result

Can the eight remaining [wave 6](../RE-001-i3906-foundation-relocations-wave6/)
dependencies be linked using other code and data? Seven match all 4,229
bytes of their complete FDEs. In the eighth, two sequence calls retain
eight masked bytes. Together 111 of 113 fields are assigned. The previous
94 masked fields fall to two, and raw equality rises from 5,940 to 6,287
of 6,295 bytes. The Storage dependency ledger contributes [nine
calls](../RE-009-i3910-storage-integration/edges.tsv) and [one task table
entry](../RE-009-i3910-storage-integration/slots.tsv). IDs, labels, owners,
dependency classes, intervals and [both generations of candidates](previous.json)
are retained. No new function, data, unwind or Storage gate credit.

| Start | Inferred role | Equal before | Equal now / bytes | Assigned fields | Offset in placed.bin |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x176feb0` | Vec cleanup, 336-byte element | 174 | 194 / 194 | 6 / 6 | 0 |
| `0x2b182b0` | Tokio task table cleanup | 104 | 128 / 128 | 7 / 7 | 194 |
| `0x3151e90` | U256 account balance | 1,943 | 2,058 / 2,066 | 30 / 32 | 322 |
| `0x3350c00` | FixedBytes<32> account hash | 1,971 | 2,058 / 2,058 | 33 / 33 | 2,388 |
| `0x4670ae0` | serde_json byte array formatter | 899 | 943 / 943 | 14 / 14 | 4,446 |
| `0x5b20f70` | Drop with nested logs | 254 | 279 / 279 | 9 / 9 | 5,389 |
| `0x5b244d0` | Optional log vector cleanup | 204 | 220 / 220 | 6 / 6 | 5,668 |
| `0x5b4c8f0` | Vector cleanup, 40-byte receipt layout | 391 | 407 / 407 | 6 / 6 | 5,888 |

## Isolation and evidence

[inputs.json](inputs.json) names the original, unlinked Rust sections
and relocation arrays. Each incoming field must be zero, supported and
nonoverlapping. The replay removes all eight complete code bodies from
the same image and removes their FDEs from the search. Replacing all
bytes with either zero or `0xcc` gives identical [first predictions](prediction.json)
and [refinement](refinement.json). The two hashes are checked before the
replay reads linked candidates or compares with intact code. All fields,
including the 19 already assigned by wave 6, are recomputed. For PC32,
PLT32 and GOTPCREL the calculation is symbol base plus addend minus
field address. The second switch reference has addend 896. Every
other addend is −4.

This is a retrospective analysis. The starting VAs, lengths, dependency
labels and disjoint witness locations are known. The first comparison
exposed failed offsets before refinement. No failed field value was
used to select a replacement. The final comparison records observations
separately. The replay uses the target's disjoint code and linked data
to predict selected placements. It does not reconstruct a complete
link or establish original Rust type names for layout-equivalent probes.

[Search](predict.py) requires complete unheld FDE peers with identical
bytes after removing the compiler's fields, the same reference offsets,
and consistent unwind data. Peer counts in table order are 7, 2, 2, 2,
2, 3, 6 and 1. Shared slots require agreement, with dynamic relocation
and PLT checks for memcpy and _Unwind_Resume. A single peer cannot
choose the receipt destructor. CFI comparisons include extent, CFA
program, normalized CIE, personality and LSDA bytes with type identities.
All eight agree with disjoint peers. The two decoder frames and their
parent also agree with the compiler object.

* **Vector.** Collector `0x176ef00` passes a 304-byte input to the
  converter and advances a 336-byte output. Both 336-byte cleanup loops
  at `0x176bde0` call `0x176fa90`. Of seven matching 1,056-byte bodies
  only that copy has its four-entry switch immediately after the
  converter's five-entry switch. Both tables land on decoded instructions.
  Transfer of this nearby element layout and table order is an assumption.
* **Task.** `0x2b3ddb0` loads `0x6449510`, whose slot at +40 points to
  the held task method. The other methods at +0, +16, +32 and +48 have
  a single common direct callee, `0x2ab7290`. The same rule predicts
  +43 on 100 eligible disjoint tables covering all 52 body variants
  when the two allocation size immediates are also omitted.
* **Account.** The [persisted DbAccountInfo reader](../RE-009-i3910-account-visitor/)
  at `0x3262b90` matches its 5,937-byte compiler section outside 73
  relocations. Its symbols bind +799 and +5405 to FixedBytes and +1086
  to U256. Parent and sibling decoders constrain short reads, error
  destruction, formatting, and the four decode.rs locations. For each
  split switch both replicas agree on the 225 and 18 local labels.
  All are compiler instruction boundaries. Exactly one complete aligned
  table survives in .rodata for each decoder. Expected-format methods
  distinguish 256 bits and 32 bytes / 64 hex digits. The slice conversion
  error uses the same location-to-vtable spacing as both replicas, then
  three common records tie it to the hex error. That spacing is a layout
  assumption. Compiler object identities and all child size mismatches
  are retained in [objects.json](objects.json) and the first prediction.
* **Formatter.** Caller `0x46545c0`, its other formatter and a nearby
  formatter share reserve `0x43bd910`. The nearest disjoint LEA users on
  both sides select one of 34 complete digit-pair tables. Among 12
  copies of ser.rs line 1979 column 9, only `0x6493860` has decoded
  LEA users in the ±512 KiB search range. This assumes local constant
  reuse. The alternate tables and locations fail comparison.
* **Logs and receipts.** Two 620-byte callers lead to the same vector
  and the same 431-byte sibling `0x5b4df60`. A second 431-byte body in
  the other unit supplies the matching role graph. Those siblings pin
  the nested cleanup, 80-byte log stride and optional vector destinations.
  Five 239-byte cleanups share the log element in each unit. The receipt
  choice assumes corresponding order around the element and the cleanup
  immediately before the optional vector. The 377-byte family calls
  the adjacent candidate in both units. A separate 520-byte vector
  with the 40-byte receipt and 80-byte log strides calls the earlier
  candidate `0x5b1bfc0`. Four same-element alternatives and the other
  unit's copy fail. Source type identity remains open.

## Negative results and the two unresolved calls

The [first comparison](first-comparison.log) missed three fields and
six bytes. [Refinement](refine.py) distinguishes the counted sequence
from the extension reader. The initial choice `0x3d41050` consumes an
additional state byte at input +12, initialized in the extension path
at `0x2f71f60`. The ordinary caller supplies the reader and count.
The compiler and both disjoint ordinary replicas reference any_num twice.
The two identical 32-byte length constructors have three disjoint callers.
Only `0x3d44cc0` has the counted input, both number references, both
short reads, both length errors and the 32/33 checks. This predicts
FixedBytes +421. The object child has 794 bytes and the selected child
778. Other child differences include 439 versus 354 for the iterator,
192 versus 196 for slice conversion, and 235 versus 56 for error drop.
These establish no child body matches.

The U256 order hypothesis failed at +454 and +1655. Both compiler
methods have identical unlinked bodies and identical relocation lists.
Both disjoint 116-byte methods have the same five outgoing references
and unwind record. [ambiguity.py](ambiguity.py) finds no disjoint direct
rel32 call/jump or RIP LEA, even between known FDEs, and no matching
dynamic addend or absolute 64-bit word. Indirect or computed pointers
are outside this search. The [final comparison](comparison.json)
observes +454 → `0x431e380` and +1655 → `0x431e220`. All four pairings
pass the two masks and just that pairing matches raw bytes. Using the
measured pairing would make this circular. Both fields remain zero in
[placed.bin](placed.bin). Further progress needs independent evidence
for the link order of those two distinct monomorphizations.

The checked controls reject 67 alternate links outside the remaining
masks, 111 one-byte displacement shifts and every one of the 6,287
single-byte mutations outside the masks. Eight masked mutations still
pass. The replay checks 94 previous mask positions and rejects a
missing task slot, corruptions in either second switch, contradictory
GOT votes and removal of the counted reader's first any_num reference.

## Reproduction

From the repository root with Python 3.12, Capstone 5.0.7, the original
compiler packets and the authenticated #115 artifact, run

```sh
p=research/work-items/RE-009-i3910-wave639
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B "$p/ambiguity.py" | diff -u "$p/ambiguity.log" -
```

Use `--export DIR` for fresh comparison files and `--propose PATH`
for the standalone, unapplied replacements. [export.log](export.log),
[replay.log](replay.log) and the [Linux x86-64 replay](boat09.log)
give matching digests. The proposal SHA-256 is
`45c6c450fede5284d5207b3fab83ce5d3d2fe542117bf32cb154a5983f6bc1d5`.

[capture.py](capture.py) reads retained Rust 1.95.0 Linux ET_REL files
from the account visitor build. This task reused the existing build.
The [original recipe and dependency notices](../RE-009-i3910-account-visitor/README.md)
apply. To regenerate the attachment with its offline dependencies,
use an unused work directory and the same toolchain, paths and flags.
Object names and symbol suffixes can depend on build context.

```sh
a=research/work-items/RE-009-i3910-account-visitor
bash "$a/build.sh" work/account-wave639
PYTHONPATH=tools python3 -B "$p/capture.py" work/account-wave639 \
    > work/account-wave639/objects.json 2> work/account-wave639/capture.log
cmp "$p/objects.json" work/account-wave639/objects.json
cmp "$p/capture.log" work/account-wave639/capture.log
```

No captured binary was executed. No runtime, chain or public network test was performed.

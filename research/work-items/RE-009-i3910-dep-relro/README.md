# RE-009 #3910 · Read-only records reached from Storage dependencies

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet tests 16 previously uncovered .data.rel.ro objects reached
by 18 PC-relative instructions in 13 Storage dependency FDEs. It
predicts all 54 dynamic addends with the 16 objects and their relocation
records hidden simultaneously. All 54 predictions agree with the complete
24-byte ELF64 RELA entries. The [comparison](comparison.json) preserves
each predicted and observed encoding.

**Eleven mixed objects qualify for 408 data bytes.** Of those bytes, 192
are outside pointer slots. The remaining 216 are zero-filled on disk and
use 27 independently checked R_X86_64_RELATIVE addends. The five arrays
containing only pointers receive no registry credit. The scope is limited
to dependency data. No new instructions, string bodies, method bodies,
RELA windows or first-party Storage behavior are claimed.

## Mixed records

Addresses are ELF virtual addresses. The displacements below use decimal
byte offsets from each consumer start. All input bytes in
[relro.bin](relro.bin) come from compiler sections. Its offsets are
`records[].source_offset` in the comparison.

| Address | Bytes | Slots | Role | Consumer and displacement |
|---|---:|---:|---|---|
| 0x63f99c0 | 88 | 8 | Borrowed shlex QuoteError vtable | 0x14cb630 + 7 |
| 0x63f9f60 | 88 | 9 | Boxed anyhow ErrorImpl vtable | 0x14cb970 + 6 |
| 0x63fe758 | 32 | 1 | Duration Debug reference | 0x15eae30 + 71 |
| 0x64375c0 | 32 | 2 | FromUtf8Error Debug | 0x26e2a80 + 349 |
| 0x6437778 | 24 | 1 | base64 encode.rs line 216 column 9 | 0x26e2a80 + 299 |
| 0x6437790 | 24 | 1 | base64 encode.rs line 55 column 28 | 0x26e2a80 + 356 |
| 0x64377a8 | 24 | 1 | base64 encode.rs line 168 column 45 | 0x26e2a80 + 275 |
| 0x646f030 | 24 | 1 | Rayon slice/mod.rs line 843 column 40 | 0x3ebe630, 0x3ebe950, 0x3ec15a0 + 734 |
| 0x64c2998 | 24 | 1 | shlex bytes.rs line 410 column 9 | 0x5c67050 + 1230 |
| 0x64c29b0 | 24 | 1 | shlex bytes.rs line 224 column 46 | 0x5c67050 + 1176 |
| 0x64c29c8 | 24 | 1 | shlex bytes.rs line 225 column 13 | 0x5c67050 + 1203 |

## Compiler evidence

The two [local builds](build.log) used rustc 1.95.0 and LLVM 22.1.2 on
Apple silicon targeting x86_64-unknown-linux-gnu. Both builds used a
single low-priority job, checked overflow and ThinLTO. No networking,
probe execution or captured node execution occurred. An initial build
attempt passed an unsupported LLVM threads option. The [working command](build.sh)
omits that option. The build log preserves vendored warnings and
substitutes a dot for the local checkout root.

[One probe](probe.rs) retains the vendored shlex 1.3.0 quote and base64
0.20.0 encode functions. rustc remaps the vendor prefix while compiling,
so the source path lengths, coordinates and pointer slots are original
compiler output. The [other probe](anyhow.rs) retains four constructors
from anyhow 1.0.86. [Extraction](capture.py) follows ELF symbols from
each constructor to its six-slot table and the associated trait records.
Both runs yielded the same [compiler export](compiler.json).

The inputs also include original ET_REL exports from
[restore-drops](../RE-009-i3910-restore-drops/),
[db-ffi](../RE-009-i3910-db-ffi/),
[account-link](../RE-009-i3910-account-link/),
[rayon-link](../RE-009-i3910-rayon-link/) and
[drop-twins](../RE-009-i3910-drop-twins/). These supply full consumer
shapes, the Duration table and formatter, the Rayon Location and the
decoder switch arrays. The earlier Duration formatter export records
offsets only, so its field kinds and addends remain null. The original
probe and current build hashes are in [INPUTS.sha256](INPUTS.sha256)
and the packet manifest.

The small base64 and shlex probes emitted 433- and 1,348-byte callers.
The corresponding node callers have 430 and 1,284 bytes. Their matching
earlier compiler shapes establish the PC32 uses. The new probes supply
the data objects. A prior shlex path used the Cargo registry spelling
with 88 bytes. The remapped compiler record uses the 62-byte vendor path.
The new String error probe also emits the target's 114- and 72-byte
cleanup shapes where the earlier build emitted 108 and 66 bytes.

## How the slots were assigned

[Prediction](predict.py) checks a complete FDE against its prior compiler
shape outside the object's fields and verifies each PC32 operand at an
instruction boundary. These references locate the input sections without
reading their contents. [Replay](replay.py) fills the resulting 624 bytes
and every associated .rela.dyn record with 0x55, then 0xcc, removing
the corresponding parsed relocations. Both predictions have SHA-256
`6b05f752e3d6bf8cb6794849a487fa04c8e2f9404410395d37cb2001c920b8db`,
fixed before comparing the addends. [Predictions](predictions.json)
include the code witnesses, method cohorts and inferred slot addresses.

* Each of the three complete compiler path strings occurs once in
  .rodata. Their addresses are 0x439c57 for base64, 0x43f20f for Rayon
  and 0x44431b for shlex. All three Rayon references agree.
* Three 575-byte Debug methods match the Duration shape and literal.
  The nearest to the consumer is 0x15ea310. Of two matching FromUtf8Error
  formatters, the one at 0x262d990 has no remaining RELATIVE user after
  redaction. The nearest of four unused matching drops is 0x26b06b0.
  The inner Vec drop is distinct in both UTF-8 groups.
* Exactly four copies each of the reference accessor, box accessor and
  downcast have no remaining RELATIVE users. Compiler TypeIds distinguish
  the integer, formatting and String downcasts. The unpaired downcast
  supplies the QuoteError class. Its native constant also occurs in
  precisely one of the two unused members of a contiguous 39-method
  TypeId group. The other member supplies the boxed type.
* The concrete QuoteError TypeId differs between this build and #115.
  The values are `3b3657a319e3af56c8f85e785abc11d8` and
  `78fc1d8e208bf91ab0918070417f0274`. The placement uses the
  relationship between two disjoint native methods. It does not credit
  the compiler's differing identifier. The Debug and Display methods
  reference the expected Nul name and shlex diagnostic.
* Each preceding 32-byte Display table supplies the corresponding
  Display slot and any destructor. Integer and formatting peers agree
  on the shared Error methods. Three unused zero-return leaves match
  the cause method. Only 0x15ae3d0 precedes two other cause entries
  used by complete outside Error tables.
* Link order, locality, alignment and the absence of outside RELATIVE
  users constrain some choices. These are hypotheses about this ELF.
  Direct calls, indirect calls or another linker layout could violate
  the assumptions. The raw RELA comparison tests the actual results.

## Comparison-only arrays

| Address | Size | Role | Consumer |
|---|---:|---|---|
| 0x63fa258 | 48 | anyhow QuoteError | 0x14cbe80 |
| 0x6464fd8 | 24 | Three decoder diagnostic pointers | 0x3046600 |
| 0x6484648 | 48 | anyhow MessageError with String | 0x4303220 |
| 0x649e4a8 | 48 | anyhow TryFromIntError | 0x4ece490 |
| 0x649e538 | 48 | anyhow fmt::Error | 0x4ece5e0 |

The three decoder messages each occur once and have the lengths read
by the same consumer. The error constructors share backtrace helpers
with disjoint neighboring method arrays. The zero-sized payloads also
share cleanup roles. The String case has one otherwise unused matching
drop and a peer of the same allocation size for drop-front. The
accessors pair through the native TypeId vectors in the outside trait
tables. All 27 addends are recorded in `comparison_only`. Every one
of the five arrays correctly fails the registry check for an extent
with no comparable non-relocation data.

## Checks

The [offline log](offline.log) records rejection of all 54 one-byte
addend shifts, one bit flip at each of 624 byte positions, two changed
TypeIds, an altered path and a deleted outside UTF-8 pointer. The last
control initially tripped the uniqueness check earlier than expected.
It explicitly checks for two free formatters. An isolated run of
`byte_progress.load_coverage` accepted all 11 proposed windows. They
were disjoint from 176,415 node #115 data windows across the root and
567 shards before inclusion.

Run from the repository root with Python 3.12 and Capstone 5.0.7.

```sh
p=research/work-items/RE-009-i3910-dep-relro
shasum -a 256 -c "$p/INPUTS.sha256"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/replay.py" --blind
python3 -B "$p/replay.py" --controls
```

To repeat object extraction with the Linux standard library already
installed for Rust 1.95.0, use two fresh scratch paths.

```sh
"$p/build.sh" work/relro-one
"$p/build.sh" work/relro-two
python3 -B "$p/replay.py" --objects work/relro-one work/relro-two
```

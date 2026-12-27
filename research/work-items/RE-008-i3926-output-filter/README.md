# Consensus output filtering in two phases

RE-008, issue #3926. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [event-loop packet](../RE-008-node115-consensus-event-loop/filter.tsv)
reports membership outcomes for three copies of each message. The filter
at `0x2317b10..0x2317dae` also has two dispatch tables and separate
unwind paths. This comparison checks what changes once the first row has
been dropped. It reads the captured image only as data.

## Two tables

The tables at 0x5ea6cc and 0x5ea6f0 each contain nine signed 32-bit offsets
relative to the table base. A nonnegative first word selects the block arm.
For the other eight inputs the tag is the first word minus 2^63, and its
table index is the tag plus one. This statement is restricted to the
decoded input shapes observed in the earlier packet.

| Input | Round source | Before the first drop | After the first drop |
| --- | --- | --- | --- |
| Block | See below | +0x9e | +0x184 |
| Tag 0 or 7 | None | +0x5a | +0xfe |
| Tags 1, 2 or 3 | Message +0x48 | +0x40 | +0x172 |
| Tag 4 | Message +0x80 | +0xba | +0x17b |
| Tag 5 | Message +0x50 | +0xc0 | +0x1a0 |
| Tag 6 | State +0x380 | +0x47 | +0x1d3 |

The last two columns are instruction offsets from the filter start. A block
with a direct certificate selects message +0x60. A timeout selects +0x58
when the extra certificate is absent and +0xe8 when present. The second
loop addresses the next row from the previous one, so its displacements
include a stride of 376. Both loops call the predicate at 0x2e11140.

## Rejection and compaction

A kept prefix advances without copying. A false predicate first reaches a
call through 0x64e0b20 to 0x1560a40. Later rejections check the same build
mode cell inline. The helper and the inline path refer to the cell at
0x64f01c0, the state word 24 bytes later, the same two Once records and
the same indirect call slot. This does not identify any logged text.
Both rejection paths call the destructor at 0x230bc90.

After the first rejection, the read index is ahead of the write index.
Kept rows use memcpy for one full stride. The exception table maps the
second membership query to +0x263, where the current row remains in the
suffix. The later destructor's landing pad at +0x25b advances the read
index first. The shared cleanup uses memmove on the remaining suffix,
updates the length and resumes unwinding. No panic path was run on the node.

## Scope

The independent Rust model uses synthetic payloads to reproduce the
layout. The predicate is supplied by the tests. Its normal stand-in does
not implement membership lookup. Nested vectors model ownership and drop
work only. The static verifier checks the accesses, branches, tables,
imports and exception entries above. Equal jump-table grouping alone does
not demonstrate equal machine code, complete behavior or a closed gate.

## Independent Rust comparison

The [Rust probe](filter.rs) compiles the output list and the membership
filter. The compiler emits a five-byte tail jump for the wrapper. The
compared symbol is the entire `Vec::retain` specialization reached by that
jump. [build.py](build.py) follows the actual relocation, checks the
function's extent and extracts both jump tables from its object.

| Measure | Equal | Total |
| --- | ---: | ---: |
| Original object | 608 | 670 |
| Outside 16 relocation fields | 606 | 606 |
| After target-assisted placement | 670 | 670 |
| Signed relative case entries | 18 | 18 |

The 670-byte extent, CIE, CFA program and exception metadata match, including
all seven call-site ranges and four cleanup landing pads. The table section
contains 18 actual PC32 relocations. Subtract each cell's offset within its
own table from the relocation addend to recover the compiler's branch target
within the function. Write that target relative to its table base, not to the
start of the shared section. All 72 bytes agree. No case is reordered or
retargeted to an observed instruction. Changing even one case by one byte
fails the replay.

The closure uses three distinct vote arms. Combining them into one pattern
gave a 676-byte function in a comparison build. Sharing the same proof
type for the direct, timeout and extra certificates permits one common
round-field load. A fallible membership callback and synthetic owned payloads
preserve cleanup paths. The callback in the state prefix is a test seam,
not a claim about its native type. The separate lazy-value crate allows
ThinLTO to inline only the later rejection path. The mock value is empty.
No real membership or build-mode implementation is claimed.

The chosen table base, membership and destructor roles are measured layout
inputs from this build. The replay resolves imports from ELF metadata and
cross-checks the lazy initialization references against the other helper.
It uses these assignments only in the 16 compiler fields. A test denies reads
of the filter and both target tables until placement is finished. The
comparison does not establish independent link order or close the identity
gate.

## Replay

Use the pinned artifact as data. The optional rebuild uses Rust 1.95.0
targeting x86_64-unknown-linux-gnu. The host tests run only the independent
Rust model with synthetic rows and membership answers.

```sh
p=research/work-items/RE-008-i3926-output-filter
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild --test-model
python3 -B -m unittest discover -s tests -p test_consensus_output_filter_115.py
```

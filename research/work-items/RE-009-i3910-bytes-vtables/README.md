# RE-009 #3910 · Conditional Bytes callbacks in Storage

The reader and the archive cleanup paths call methods through a four-word
Rust `Bytes` value. [102 open instructions](calls.tsv) pass the receiver
checks below. **Under the table and compiler assumptions**, the first
word can select one of 60 method tables. A successful clone can return
58 of them. The two promotable variants always return the shared table.
The original receiver can still use its own destructor after the clone.

All addresses refer to Linux x86-64 node #115 at `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The node was read as a file. Only the independently compiled Rust unit
tests ran. No registry or gate change follows from this packet.

| Calls in [the current ledger](../RE-009-i3910-storage-integration/sites.tsv) | Count | Vtable slot | Conditional set in [methods.json](methods.json) | Size |
| --- | ---: | ---: | --- | ---: |
| Contract input clone | 2 | 0 | clone | 60 |
| Drop clone result or static empty fallback | 4 | 32 | result | 58 |
| Archive header cleanup | 4 | 32 | drop | 60 |
| Dependency cleanup | 92 | 32 | drop | 60 |

[sites.py](sites.py) decodes the instructions, repeats the reaching-definition
checks in the [first-party](../RE-009-i3910-indirect-fp/) and
[dependency](../RE-009-i3910-indirect-dep/) studies, and requires the
original receiver evidence. It checks all 102 entries against both the
method ledger and the independent instruction ledger. The narrower
[reader](../RE-009-i3910-archive-receivers/), [contract](../RE-009-i3910-contract36/)
and [decoder](../RE-009-i3910-evm-receivers/) results still apply under their
own hypotheses. In particular a map replacement is excluded on ordinary
reader paths. The two fixed and one bounded decoder calls are outside
these 102. No claim is made that all the entries in a set occur at a site.

## What the census assumes

1. The value obeys the linked `bytes` representation. The pointer and
   length occupy +8 and +16. Slot +24 holds the atomic data pointer.
   The method table has five consecutive local function pointers supplied
   by ELF RELATIVE relocations. Their types follow the six definitions in
   [bytes.rs](../../../src/node115-l1-block-number-precompile/vendor/bytes-1.11.1/src/bytes.rs)
   and [bytes_mut.rs](../../../src/node115-l1-block-number-precompile/vendor/bytes-1.11.1/src/bytes_mut.rs).
2. The ordinary families retain one of the observed `is_unique` images.
   For a user-supplied owner the check assumes either the observed false
   stub or the independent inline increment condition below. The two
   screens test different instructions. A different compiler, thunk,
   dynamically constructed table, foreign implementation or unobserved
   alias can fall outside both. The machine code does not establish the
   source type of every incoming value. All 102 sites remain open.

[windows.tsv.gz](windows.tsv.gz) retains all 15,492 overlapping runs,
including starts in longer arrays. Each row has five addresses or symbolic
relocations, an observed fourth-method shape, and a five-character FDE
membership vector. [census.py](census.py) checks both relocation sections,
including absolute, GOT, PLT and TLS entries. The one executable load is
entirely file backed. Of 14,312 local runs, 20 include one or more of 13
pointers without an indexed entry. The first scan includes them all. This
extends the previous 14,292-run search. An additional 1,180 runs have an
external word. Of these, 664 have a symbolic fourth word and 516 have a
local fourth word with none of the four signatures. External symbols are
never dereferenced. The additional runs receive no local method credit.

## Distinguishing static bytes from an arbitrary owner

The fourth word points to the shared test once, the shared mutable test
once, the tagged test twice and a three-byte constant-false stub 255
times. The five known source tables and the promotion helper are checked
against the previously linked 9,360-byte crate section and 58 relocation
slots. [tables.py](tables.py) follows the successful pointer and length
stores, the two reference-count offsets, the compare-exchange winner and
loser, and the original free paths. Fifty-six tables have the two static
conversion functions. The clone in each writes the input pointer and
length, its own table and a null data word. Each destructor is a single
return. The two tagged inputs return `0x6404008` on every successful path,
including the race in which the temporary allocation must be released.

The remaining 199 false stubs fail a required method operation. The
[individual disassembly prefixes](census.json) preserve each rejection.
This test does not require an inlined increment.

| Witness | Runs |
| --- | ---: |
| Returns without populating the result | 158 |
| Writes only an eight-byte tag before returning | 4 |
| Access beyond a 32-byte output through unmodified RDI | 31 |
| Access beyond the input word through unmodified RSI | 1 |
| Slot +16 returns a scalar without writing a BytesMut result | 4 |
| Reads the destination as an initialized buffer | 1 |

For the last case, `0x6495398` points to `0x474c3a0`. When the incoming
buffer pointer is non-null, the method subtracts two uninitialized output
words and compares the result with the numeric pointer. On the copy path
it obtains the destination from the same output, passes the pointer as
`memcpy` length and later reads output +32. A result-only pointer supplies
none of these values.

[atomic.py](atomic.py) separately decodes each of the 9,783 distinct
first entries without consulting the fourth word. Its hypothesis for
`Owned<T>` is a first locked operation that increments the full-width
owner count using INC, ADD or XADD before a control transfer within 160
bytes. It finds 92 runs with a locked operation. Of the 15 increment or
addition candidates, two are the known shared headers. The others use a
narrow operand, a global counter, an invalid output offset, a different
addend or a different return layout. The [closest case](atomic.json) at
`0x4770f40` really loads the incoming pointer from RSI and increments its
first word. All paths to its return at `0x4771038` put null or the counted
allocation in the first result word. A writable count cannot be the
read-only method table. Out-of-line atomics or a different instruction
sequence would require a further check.

## Reproduction

Run from the repository root with Capstone 5.0.7 and pyelftools 0.33.
The second command additionally needs Rust 1.95.0, GNU sha256sum and the
Linux x86-64 target. Use a new output directory.

```sh
p=research/work-items/RE-009-i3910-bytes-vtables
bash "$p/replay.sh"
bash "$p/replay.sh" --rebuild work/bytes-vtables-rebuild
```

[Local](offline.log) and [Linux](linux.log) replays agreed on all five
exports, including the uncompressed run list. Twenty negative controls
cover missing cases, wrong transitions, duplicates and changed receiver
proofs. The [public Rust probe](owners.rs) instantiates four owner types,
checks that same-pointer slices keep distinct lengths, and observes one
final owner release. [Compiler records](compiler.json) are derived from
ELF relocation targets, their order, each clone's back-reference, caller
code and per-section digests. Each [O2](o2.log), [O3](o3.log) and
[size](os.log) build passes the synthetic test on Linux. All three objects
show a three-byte false return and a direct full-width increment at +3.
[Twenty-one object mutations](compiler.log) were rejected. The first
cross-compile used an [unsupported LLVM option](unsupported-threads.log).
The replay omits that option. A fresh Linux build reproduced the same
three object digests. No compiler control is a proof of the full link.

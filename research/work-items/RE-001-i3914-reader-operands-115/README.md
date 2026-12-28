# RE-001 #3914 · Record names and source locations in 90 L1 readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base dd756259d00. Static ELF and compiler object comparisons.

## Which inputs changed?

The [five-component repair](../RE-001-node115-five-record-names/)
left its 90 L1 rows on the [waiting list](../RE-001-node115-five-record-names/waiting.tsv).
Their registered builds predated the name repair. That packet recovered
294 name references but retained 372 different panic locations in the
same functions. Its stored objects remain the control. The following
counts use only the L1 rows, selected by their window IDs and starts.

| Probe | Node functions | Corrected source locations |
| --- | ---: | ---: |
| global-votes | 75 | 297 |
| trading-state | 7 | 42 |
| p05-second | 5 | 30 |
| wave20 | 3 | 3 |

[build.py](build.py) stages these four harnesses with the earlier name
substitutions. It maps dependency paths to the three source directories
observed in the node under `/home/ubuntu/hl/code_Mainnet/z_vendor`.
These paths and names are fitted inputs. For rmp-serde and serde_core
the path change suffices. In the two JSON harnesses 24 references to
`read.rs` would still say 597:9 instead of 570:9. Following the
[map reader comparison](../RE-001-i3906-foundation-map-reader-operands/),
these two copies use the repository's vendored serde_json 1.0.152 in
place of 1.0.154. The index increment in that release is at 570:9.
This does not establish the original build's full dependency graph.

## Result

Two clean offline builds give the same [extracted records](comparison.json)
and [comparison log](replay.log). The 21 distinct Rust bodies cover
90 full FDEs, 265,800 bytes. All 246,928 bytes outside 4,718 four-byte
compiler displacements agree. The normalized CIE, personality, CFA,
LSDA, type entries, filters and 1,674 call sites agree. No frame address
or final link identity is inferred.

* All **1,683 data operands** agree under the
  [content checks](../RE-001-node115-five-operand-audit/node.py).
  They include 468 byte sequences, 1,098 objects and 117 table references.
  The 294 repaired names are RawSignatureTracker (255), UniqueKeyState (24),
  Range (6), ValidatorHardPolicy (6) and MultiSigTracker (3).
  The 372 corrected locations agree on path, length, line and column.
  The objects include 306 formatter pointers checked by the masked
  callee body fingerprint. Their internal relocations remain open.
* The table descriptors extend to the end of their input section.
  For example 0x17c1b80 uses 0x49d9a4, 0x49dd28, 0x49dd70 and 0x49dd84.
  These are four adjacent tables of 225, 18, 5 and 18 entries. Counting
  each suffix separately would repeat entries. [verify.py](verify.py)
  checks the load, sign extension, addition and jump pattern, the addends
  against the observed bases, and all **7,188** case offsets against
  instruction boundaries, counting each cell once per consumer.
* The 1,974 function, 941 GOT and 120 PLT references still use destinations
  read from the node. Called symbols are leads. Where equivalent reader
  bodies call different destructors the record retains the alternatives.
  This leaves 46 call sites with two alternatives. Matching the data
  does not attribute each identical copy to a unique Rust type.

The registry uses the already pinned
[placed bytes](../RE-001-node115-five-record-names/placed.bin).
The verifier joins the [prior comparison](../RE-001-node115-five-record-names/comparison.json)
to the new records by unlinked body SHA-256. It recomputes the placed
bytes, checking every field's offset, kind, addend and destination and
rejecting data differences. Rust symbol comparison removes trailing
legacy hash and LLVM number suffixes. No data content is masked.
The superseded rows are retained as `prior_candidate`. Window IDs,
owners, extents, compared bytes and gate status are unchanged.

## Callee comparison at 205b3d65f17

[calls.py](calls.py) follows all 3,035 non-data operands in this same build.
It resolves section symbols by object, section and offset. For an undefined
Rust symbol it requires exactly one definition in the build by **full**
symbol, before removing hashes for display. It keeps the distinct choices
for identical reader bodies. All 40 compiled reader copies agree on each
outcome, including each differing offset in equal-length comparisons.
A search by shortened name alone misses unnamed section targets and may
substitute a different specialization.

[helpers.json](helpers.json) records the unlinked bodies, relocations and
normalized frames, keyed by record digest. [calls.tsv](calls.tsv) gives the
result for each operand and the offset of each differing fixed byte when
the lengths agree. Offsets are decimal. Addresses are hexadecimal.

| Form | Code and unwind match | Other evidence | Mismatch |
| --- | ---: | ---: | ---: |
| Direct call | 1,503 | 120 | 231 |
| Indirect call through the GOT | 516 | 425 | 0 |
| Tail jump | 6 | 0 | 0 |
| Function address loaded by LEA | 234 | 0 | 0 |

The 2,259 matching references reach 442 distinct FDEs. Across those FDEs,
163,053 of 180,705 bytes lie outside the 4,413 four-byte helper relocations.
All fixed bytes and normalized unwind records agree, including 1,196 LSDA
sites. Internal helper destinations remain unverified here. The two external
symbols have no definition in the captured objects. The PLT jump resolves
to the dynamic import `_Unwind_Resume`. The other 425 calls use
`_rjem_sdallocx` and reach 0x635de30 via 0x64df4a0, as observed in the
[allocator analysis](../RE-002-i3929-hl-node-jemalloc/).

The 231 differences lead to 60 distinct helper starts. The test separately
replays the registered bodies at all 60. A separate witness cannot fix a
mismatch in this build. Three invalid_length helpers agree when reached
from some readers but differ in wave20 (82 versus 93 bytes). Of 192 extent
mismatches, 108 are peek_error, 207 versus 102 bytes at 0x1d75420 and
0x3ef1a90. See the [independent JSON builds](../RE-002-node115-json-reader-error-copies-link/).
Of 39 equal-length mismatches, three reach 0x24b23a0. The remaining 36
pass the IO error by value where the node passes a pointer. See the
[pointer experiment](../RE-002-node115-io-error-pointer-drops/).
This analysis leaves ownership, transitive equivalence and gates unchanged.

## Two IO argument conventions at 3641b6e3dd0

The 36 two-byte discrepancies above all occur on cleanup paths from
nine MessagePack readers. Eighteen more readers call the same forms
with no discrepancies. What accounts for the split?

[The earlier pointer probe](../RE-002-node115-io-error-pointer-drops/)
suggested keeping the IO destructor address. Doing this directly in
exercise_all produced a matching destructor in another codegen unit.
None of the 36 references reached it. The [extra visitor](keep_io.rs)
instead makes the function pointer observable in a MessagePack map
visit. This preserves the pointer argument in the unit containing
the cleanup handlers. The visitor is a build input. The cause of
argument promotion in the original node build remains unknown.

[io_drop.py](io_drop.py) checks that both builds give the same 11
unlinked reader bodies, data descriptors, call names and unwind records
used for the 75 global-votes FDEs. For the 27 affected readers it
follows the actual symbol definitions through four cleanups per reader.
The node has three groups, each with nine readers and a shared IO drop.

| Error cleanup | IO drop | IO bytes | RDI on the IO path | References |
| --- | --- | ---: | --- | ---: |
| 0x189f500 | 0x189e140 | 206 | load the field | 36 |
| 0x30273d0 | 0x3025e80 | 209 | pass the field address | 36 |
| 0x48736b0 | 0x48722a0 | 206 | load the field | 36 |

Each reader calls one 56-byte Error cleanup and calls its own 68-byte
Result cleanup three times. The IO field is at +8 in Error and +16
in Result. All 108 references reject the other build at exactly two
bytes. The [per-reader log](io.log) gives the addresses. Across the
30 distinct handlers and three IO drops, all 2,097 fixed bytes of
2,625 agree outside 132 four-byte compiler fields. All normalized
frames and six LSDA sites agree. The replay also verifies the
210 signed jump-table entries, size-aware deallocator slots and
unwind imports. For each Result success arm the tail destination
is also the destination of three direct reader calls, both in the
compiler objects and in the node. The success bodies still have the
limits reported in [calls.tsv](calls.tsv).

Both [chains](io.json) reproduce in independent builds. No single
build here matches both argument conventions. The original negative
comparisons remain in place. No new windows or gate credit.

## Replay

Run from the repository root with Rust 1.95.0, the locked Cargo cache
for wave20, Capstone, and the pinned node. No probe or capture runs.
The compiler objects are copied by the existing linker stand-in.

```sh
d=research/work-items/RE-001-i3914-reader-operands-115
out=$(mktemp -d work/readers.XXXXXXXX)
CARGO_BUILD_JOBS=3 python3 -B "$d/build.py" "$out"
python3 -B "$d/verify.py" --objects "$out" | cmp - "$d/replay.log"
python3 -B "$d/verify.py" | cmp - "$d/replay.log"
python3 -B "$d/calls.py" --objects "$out" | cmp - "$d/calls.log"
ptr=$(mktemp -d work/pointer.XXXXXXXX)
CARGO_BUILD_JOBS=3 python3 -B "$d/build.py" "$ptr" global-votes-pointer
python3 -B "$d/io_drop.py" --value "$out" --pointer "$ptr" | cmp - "$d/io.log"
python3 tools/run_tests.py tests --only tests/test_l1_shared_reader_calls_115.py tests/test_l1_shared_reader_operands_115.py tests/test_five_record_names_115.py tests/test_agy_l1shared_relocation_fields_115.py tests/test_agy_l1shared_relocation_fields_w2_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The two relocation tests passed before replacement. Each then failed
its direct source-path assertion because a new reader superseded the
tested row. They now use the repository's existing ReplacedRows check
to verify every successor before making the same assertions on the
original row. The new tests exercise changed code, names, locations,
jump targets and frame instructions. They also compare both generations
of all 90 rows against the ELF.

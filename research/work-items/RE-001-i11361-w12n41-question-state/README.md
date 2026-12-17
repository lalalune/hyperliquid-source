# RE-001 / #11361 / #3929: settledOutcome question-state conversion

Component: info-api. Worker 41, new target `0x2f162c0..0x2f16494` (ELF VAs,
468-byte complete FDE). Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The assigned coordinator snapshot's exact commit is in `evidence.json`.
Only this new packet changes. No HTTP, node integration, shared catalogue,
acceptance gate, numerical reconstruction credit, or previous packet changes.

## Bounded result

Independently authored MIT Rust in `question.rs` reconstructs the nested
question-state enum's complete successful JSON conversion:

- Native low 32-bit discriminant 1 selects `{"settled":N}`.
- The other valid variant, discriminant 0, selects `{"active":N}`.
- Payload is the unsigned 64-bit word at input +8, written as an unquoted
  decimal integer. Output appends to the existing byte buffer.

Before this work, the selected address had no registered overlapping window
and no README/source reconstruction found in the assigned snapshot
(`duplicate-check.json`). Afterward, a buildable conversion and offline
instruction comparator exist here. This does not complete `settledOutcome`.
The previous worker's `userStarState` mapper at `0x2f19330` is not reused.

## Observations and ownership

`target.asm` is the full native body. `evidence.json` pins the full artifact
digest, exact focused instruction/data records and their hashes, and actual
`.eh_frame` FDE prefixes plus `.eh_frame_hdr` records. FDE starts, ranges,
call displacements and the response jump-table slot are rechecked by replay;
function boundaries are not inferred from comments or executable membership.

The native request-name table entry 48 at `0x643ace0` has length 14;
its retained R_X86_64_RELATIVE relocation resolves to `settledOutcome`.
Request dispatch table slot 48 at `0x600120` points to `0x2975ca3`.
The focused query-map record also identifies arm 48 as `settledOutcome`, inline
future `0x29698d0`. Native dispatcher `0x2975ce2` calls that future and its
success path sets response tag 50 at `0x2975d97`. Response serializer table
slot 48 (tag minus 2) points to `0x2f00e91`, which calls `0x2ef4da0`.
The decoded direct call/tail chain is:

`0x2ef4da0 -> 0x2f16720 -> 0x2ec9fe0 -> 0x2f16fa0 -> 0x2ec66b0 -> 0x2f162c0`.

The `0x2f16fa0` field writer passes the eight-byte literal `question` at
`0x459478`, and the enum value at the start of its input, into `0x2ec66b0`.
That wrapper tail-jumps to the selected conversion. `fast-trace.json` retains
the focused ancestry, and the replay checks each retained edge against #115.
The initial backwards scan was a candidate E8/E9 byte scan; the retained
edges were checked as instruction boundaries in focused disassembly.

At `0x2f162c7` the input discriminant is compared to 1. The two branches
append `{` and `"`, then select `settled` (7 bytes at `0x64447a`) or `active`
(6 bytes at `0x644474`). The common path appends quote and colon, loads +8
at `0x2f16388`, calls unsigned decimal writer `0x2ee1ee0`, and appends `}`.
Return register is zero. Buffer layout is capacity +0, pointer +8, length +16.
Seven branch-specific reserve sites cover the five punctuation writes.

## Independent implementation and replay

From repository root, with no required arguments:

```sh
python3 research/work-items/RE-001-i11361-w12n41-question-state/replay.py
(cd research/work-items/RE-001-i11361-w12n41-question-state && sha256sum -c MANIFEST.sha256)
```

`capture.py` can regenerate the focused binary records from the target ELF;
it needs no historical Git objects or shared catalogue input. The query-name
record is a precise retained subset of the official local query-map packet,
not a dependency on its changing complete inventory.

`replay.py` verifies artifact identity and records, interprets the actual native
instructions in `model.py`, compiles the independent Rust with installed
`rustc --edition=2021 -C opt-level=3`, and compares outputs. It executes only
new Rust test programs, never captured node/visor instructions. All temporary
builds live inside this packet and are removed. Rust has no external crates,
so no invented Cargo graph or lockfile is needed.

Observed tools: Python 3.12.3, Capstone 5.0.7, pyelftools, GNU binutils 2.42,
rustc 1.95.0 (`59807616e`, 2026-04-14), Linux x86-64. Native analysis is
bounded disassembly and ELF parsing; Ghidra is absent and was not used.

`offline.log` records 1,736 exact output comparisons: both variants; zero,
decimal digit boundaries through 10,000, 32-bit and signed/unsigned 64-bit
boundaries; 16 deterministic random u64 values; 14 starting capacities; and
empty/nonempty prefixes. All 118 decoded instructions and all seven reserve
sites are visited. Writes exceeding the modeled capacity fail the interpreter;
input and existing output-prefix preservation are checked. Two Rust unit tests
also pass. The adapter rejects invalid tags 2 and UINT32_MAX; this is a safe
adapter policy, not a native malformed-enum guarantee.

Controls reject three instruction mutations (tag, payload offset, closing
brace), a semantic literal mutation, four Rust mutants (variant, payload,
closing brace, clearing the prefix), and four evidence corruptions (digest,
range, FDE size, literal bytes). Instruction mutations deliberately bypass
the digest check to test the semantic comparator itself.

The complete Rust `append_json` symbol is 526 bytes; the target is 468 bytes.
Raw bodies differ. No bytes are normalized, transplanted, padded or truncated;
no aligned-byte score is claimed. The source body hash is in `offline.log`.

`relocation.log` records successful replays from two different absolute
isolated roots (`a` and `b/deep`), each containing only replay.py, model.py,
question.rs, evidence.json and the necessary #115 ELF. Temporary copies were
removed. The identical source body hash is reported in both runs.

## Helper assumptions and limits

Three direct callees are explicit model boundaries: `0x2ecabd0` appends the
provided ASCII key bytes, `0x2ee1ee0` appends unsigned decimal, and `0x2ef3770`
reserves space. Their actual FDE records are pinned; their instruction bodies
are not reimplemented/interpreted here. The reserve fixture grows by exactly
the requested byte to exercise boundaries; native allocator growth, allocation
failure, pointer identity and OOM behavior are not compared. Rust uses its own
standard-library allocation and decimal formatting. The model retains registers
across helper fixtures; this is not a recovered helper ABI/clobber claim.

Names `QuestionState`, `Active`, and `Settled` are inferred Rust names from
observed literals; native source identifiers remain unknown. The native branch
accepts all non-1 bit patterns as active at machine level, but invalid Rust
enum representations are outside the valid-input claim. The standalone Rust
type does not promise native ABI/layout equivalence. Other response fields,
state acquisition, full query errors, helper closure, data/relocation closure,
whole-ELF identity and integrated endpoint behavior remain open.

Repository checks and their actual outputs are retained in doctor-verify.log,
reproduce-final.log, catalogue-check.log and repository-checks.log.
`make doctor`, `make verify` and `make reproduce` passed.
`make catalogue-check` failed on stale `research/catalogue/byte-coverage.json`;
no shared generated file was changed or regenerated.
The broad `make test` selected 3,221 suites and was stopped during the early
suites; its retained partial log is not a suite-wide pass. Focused static
replay is the validation for this packet. Doctor reports analysis-ready,
not exact-rebuild-ready. An initial replay was attempted before evidence
extraction finished and failed with missing evidence.json; after capture,
all semantic runs passed. No full-scope gate is requested.

Next bounded question: recover the remaining `settledOutcome` record fields
and their state-to-response conversion, separately from this nested writer.

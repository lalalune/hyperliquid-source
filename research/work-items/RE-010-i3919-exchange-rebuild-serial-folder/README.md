# RE-010 #3919: serial funding folder source recovery

- Component: exchange; node #115 Linux x86-64.
- Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `432db8c93`, branch `codex/verified-round8-20`.
- Available upstream tip: `cf51c042c`; no overlapping mapper window or source edit at that revision.
- Independently authored MIT Rust. No target execution, emulation or network fixtures.
- Result: complete-body Rust candidate for the serial mapper, with validated
  selection, transfer and ordinary unwind contracts. **Not a byte identity match.**

## Selection and missing implementation

The prior worker's `result-layout` packet supplies borrowed views; the pending
`collector-drop` commit `56e57f2bf` supplies destructor identity. Neither contains
an implementation of the mapper at `0x3914040`. They are preserved, not edited
or recredited. Existing `serial-collection` traces one successful row through
subsequent collection, and `src/exchange` implements logical ledger reduction.
This packet instead supplies the complete native-shaped serial folder boundary:
152-byte input rows, the indirect context, incoming owned collector, actual
BTreeSet selection, nested optional settlement, 104-byte output rows and two
unchanged trailing folder words. It does not replace the ledger reduction.

Latest-main catalogue and `git log --all` were checked. Highest-address cleanup
and growth callees (`0x635de30`, `0x43bc210`) already have raw-equal comparisons;
the settlement iterator and rate-search bodies are also matched. The mapper is
unregistered and remains a distinct unresolved body. The seed catalogue has no
inferred seeds. No inventory or literal analysis changed.

The existing settlement crate source is pinned by prior evidence (documented in
`result-layout`). Recovery therefore lives entirely in this new packet, with no
new crate, dependencies, shared registration, prior evidence edits or gate change.

## Original evidence and observations

Coordinates are original ELF virtual addresses. Replay reads PT_LOAD mappings,
checks the artifact digest, and reads actual `.eh_frame` FDEs:

| Body | Exclusive range | Bytes |
| --- | --- | ---: |
| Serial folder | `0x3914040..0x3914414` | 980 |
| Caller | `0x3ebf5a0..0x3ebf866` | 710 |

The direct edge is **`0x3ebf619 -> 0x3914040`**. The later call at `0x3ebf640`
is to `0x35c3610`, after the mapper returns. Only the mapper is compared;
the caller is context, not a claimed complete caller recovery.

`target.hex` retains the complete 980-byte body; `observations.tsv` retains
compact selected instructions with original bytes and no trailing spaces.
`report.json` includes every direct CFG branch and all nine call sites. All
mapper bytes decode (193 instructions); target code is never executed.

Observed behavior:

- Input rows advance by 152; the 20-byte account address starts at +128.
- Folder +24 points to an operation whose first word points to the context.
  Context words point to selection set, all-users flag, timestamp, rates and prices.
- A nonzero flag skips membership lookup. Otherwise the 20-byte key must be
  found in the BTreeSet: empty/missing keys skip settlement. This is inclusion,
  not exclusion. Traversal reads key count at node +0xe6 and children at +0xe8;
  `memcmp` compares all 20 address bytes.
- The helper receives a timestamp copy, a pre-call address copy, the account,
  cross balance at account +0x48, rates and prices. The direct helper is `0x4205370`.
- Result tag 2 at result +32 skips insertion. Tags 0 and 1 both append, including
  an empty record vector. The outer address is reloaded after the helper call.
- Push transfers the entire result, preserves the incoming collector prefix,
  and retains visitation order. Records are owned; no duplicate free is introduced.
- Return preserves folder +24..40. Cleanup releases pending records on reserve
  failure, then accumulated rows, or drops accumulated rows after a helper unwind.

The opaque account's first 128 bytes are carried as sixteen words; only +0x48
has a mapper-level meaning here. Nominal original types and the second trailing
folder word's meaning are not inferred. Synthetic callback address mutation is
a reload-order control, not a claim that the real settlement helper changes it.

## Rust candidate and comparison

`recovery.rs` reconstructs the whole mapper operation with an owned `Vec<Row>`,
a real `BTreeSet<[u8;20]>`, a 64-bit summary enum and nested `Option<Settlement>`.
It uses ordinary Rust iteration, filtering, push and destruction, with no assembly,
byte transplantation or source generation from binary bytes. The external
`funding_settle` declaration is the explicit per-user helper boundary. It is not
a dummy implementation of that helper. Tests supply a separately authored fixture
callback; the captured helper is never called. Raw context pointers require the
external helper's validity contract; this is not a general native-memory parser.

Two sequential Rust 1.95.0 builds emit the same **1,140-byte** full body, against
**980 target bytes**. `compiler.hex` retains the entire emitted body. Extents
mismatch: no truncation, padding, normalization masks or aligned-byte credit.
The report retains both hashes and every source relocation. Equal fixture
outcomes do not make these bodies equivalent.

Target call bindings are independently resolved through ELF relocations:

| Role | Target binding | Candidate status |
| --- | --- | --- |
| Per-user settlement | direct `0x4205370` | external `funding_settle`, GOT call; direct-call identity open |
| Grow outer 104-byte rows | GOT `0x64e8c80` -> `0x43bc210` | standard Vec growth; emitted growth closure not compared |
| Membership comparison | GOT `0x64dfb50`, dynamic `memcmp` | same external symbol; loader implementation outside scope |
| Pending records release | GOT `0x64df4a0` -> `0x635de30` | Rust system deallocator; allocator identity open |
| Collector cleanup | direct `0x36da130`, `0x38f4f10` | compiler Vec drop; prior packet owns target destructor comparison |
| Unwind / cleanup panic | `0x63f0a50`, GOT -> `0x1680cab` | ordinary Rust unwind; target exceptional identity open |

No source relocations are treated as permission to mask unrelated target bytes.
There are no vtable or literal-pool bindings in the selected mapper; indirect
context pointers are input state, not resolved static data. Whole-ELF, allocation
failure, double-panic, unwind metadata and surrounding Rayon integration remain open.

## Reproduce and controls

From repository root, no arguments or network:

```sh
python3 research/work-items/RE-010-i3919-exchange-rebuild-serial-folder/replay.py
rustfmt --edition 2021 --check research/work-items/RE-010-i3919-exchange-rebuild-serial-folder/{recovery,check}.rs
make doctor verify > work/worker20/doctor-verify.log 2>&1
```

Replay uses Rust 1.95.0, Python 3, pyelftools and Capstone. It writes only ignored
`work/`, rebuilds twice sequentially (never more than two jobs), checks retained
raw outputs and runs the Rust fixtures at optimization levels 0 and 3. Tool
versions and raw successful output are retained beside this README.

168 cases cover empty, leaf and multi-level sets; membership before/between/after
keys; all-users bypass; empty input; preexisting collector prefix; reserved and
growing vectors; arbitrary input order; tag-2 skip versus empty-result retention;
summary presence; address reload; helper argument offsets; and unchanged context.
An injected callback panic verifies the mutation frontier and watches both a
record allocation and the accumulated outer allocation being released. It does
not execute the target unwinder or simulate target allocation failure.

29 instruction corruption controls bypass the outer digest and must fail the
selected structural facts. Four independently compiled source mutations fail the
same fixtures: wrong selection connective, wrong cross offset, stale outer address
and dropping empty results. These are bounded controls, not full equivalence.

Development failures were retained as limitations, not bypassed: an initially
assumed caller FDE length and a mistaken `0x3ebf640` mapper xref failed replay.
Actual FDE parsing and focused disassembly established the corrected extent and
`0x3ebf619` edge above. The final replay pins the resulting evidence.

## Remaining work

The new result is an independently rebuildable complete-body mapper candidate
and ownership/selection contract, not full helper identity or integrated funding
completion. The allocator and external helper must be linked under proven ABI
contracts before production use. Next resolve the 160-byte extent difference
and external-call lowering while preserving the complete-body comparison and
all selection/ownership controls. No acceptance gate is requested.

## Resumed-worker verification

The resumed checkout contained only this untracked packet. Rechecked the available
`origin/main` at `cf51c042c` and all available prior branch history before commit;
no serial-folder implementation or registered comparison overlaps this candidate.
The current `src/node115-funding-settlement-user` has no difference from that tip.
`research/catalogue/seed-candidates.json` has no inferred seeds for this digest.

`make doctor verify` passed: analysis ready, exact rebuild not ready; authentic
artifact signatures, 39 imported files, and 10,060 evidence manifests / 72,960
entries verified. Missing Ghidra and Rust 1.94.1 are reported optional tools;
this packet uses installed Rust 1.95.0 and static ELF/Capstone inspection.
The full suite and catalogue are assigned to the coordinator. `make reproduce`
is not applicable: no inventory or literal inputs or interpretations changed.

The no-argument root replay passed on resume: 168 cases and one unwind frontier
at each of optimization levels 0 and 3, 29 structural corruption controls and
four compiled-source mutations. Retained output and both full emitted bodies
were reproduced byte-for-byte. `rustfmt --edition 2021 --check` passed for both
Rust files; `git diff --check` and the staged equivalent passed.

Fetch limitation on resume: the initial authorized background fetch remained
active while checks completed. A subsequent precommit fetch failed with
`Unable to create /home/user/jobs/4/.git/shallow.lock: File exists`.
The lock was left untouched. Overlap review therefore applies to the available
`cf51c042c` tip, not a claimed freshly fetched server tip; the coordinator must
check intervening work before integration. This does not alter the replay results.

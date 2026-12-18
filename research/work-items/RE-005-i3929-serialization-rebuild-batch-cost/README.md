# RE-005 #3929: complete batch-size result wrapper

Component: serialization helper, called from consensus RPC batching. Linux
x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `e1809c5c0c0feef690aaab3cecda7ae7914f8964` (coordinator/w13).
New independent Rust and evidence are MIT. No shared implementation, registry,
previous packet, or gate changes. Target inspection is static only.

## New result and overlap

This supplies the missing compiler comparison and executable ABI recovery for
**0x5861e30..0x5861ec5**, one complete 149-byte FDE. Prior
`RE-001-node115-rpc-batch-cost-framing` established its cost relationship and
ordinary-error cleanup, but explicitly supplied no Rust implementation.
`RE-001-node115-rpc-batch-stop-rules` establishes the caller. Those findings
are context, not new discoveries here. The serialization codec-closure
inventory lists this wrapper as uncompared. The scalar, deque, peer-map,
Body9, envelope and octet-frame packets are excluded from new claims.

`focused-inputs.json` retains the exact inventory row and relevant component
record consulted; no whole mutable catalogue or crate is pinned. Existing
source files were read only. The new packet is self-contained apart from the
authenticated target and installed tools.

## Observations

All addresses are original ELF VAs, end exclusive. Replay parses actual
`.eh_frame` FDEs, checks complete normal branches, and checks the incoming call
at 0x4faf1bb within complete caller 0x4faef80..0x4faf555. This is a selected
xref, not an exhaustive caller census.

The wrapper initializes a counter to zero and a configuration `None`, stores
the counter reference at encoder+16, and passes a reference to its input
reference to **0x5b569b0**. That batch encoder remains an external dependency.
Success tag 8 returns the counter immediately. Error tags use an eight-entry
signed-relative dispatch table at **0x935e20**:

| Tag | Observed cleanup before returning the same counter |
| --- | --- |
| 0, 1, 2, 4, 6 | none |
| 3 | if payload word +8 is nonzero, release pointer +16 with size +8, flags 0 |
| 5 | pass payload word +16 to 0x57e1970 |
| 7 | release pointer +8 with size 16, flags 0 |

The release slot is **0x64df4a0**, an actual R_X86_64_RELATIVE binding.
`observations.json` binds its addend and complete helper body, plus the encoder
and IO cleanup FDEs/hashes. All eight table targets are instruction boundaries.
The ordinary returned-error path does not roll the counter back or propagate
the error. This says nothing about panic/abort returning a value.

## Independent Rust and compiler comparison

`candidate.rs` recovers the complete wrapper with ordinary Rust local values,
matching on a nine-state `Result`, and explicit cleanup calls. Error variant
names and integer payload carriers are ABI stand-ins, not recovered application
types. Valid typed outcomes only are accepted; corrupt out-of-range native
result tags are outside the target's valid ABI. Callback and IO-observer
functions are **harness dependencies**, not recovered encoder/drop bodies.
No target bytes, assembly, linker placement, or machine-code patching produce
the candidate. No speculative Cargo graph is needed: rustc builds this
standard-library-only fragment directly.

Two serial rustc 1.95.0 object builds reproduce the entire 149-byte symbol:

- Raw unlinked equality: **135/149 bytes**; raw identity is false.
- **133/133 non-relocation bytes equal**.
- Four actual four-byte RELA operands, at offsets 50, 78, 122 and 136, are
  excluded only from the second comparison. They bind respectively to the
  batch encoder, jump table, release GOT slot and IO cleanup helper.
- Source table RELA addends reproduce all eight target branch offsets.
- No normalization of non-relocation instructions, no truncation or padding.

The Rust field order and explicit temporary reference preserve the observed
stack initialization order. A direct std-error representation produced 292
bytes (inlined IO cleanup); a raw integer-tag representation produced 180
bytes (including an extra invalid-tag branch). Both complete negative sources
are retained and their lengths reproduced. Intermediate 149-byte candidates
with different initialization order were rejected; their instruction-order
residual was resolved by the ordinary Rust local structure above.

## Replay and controls

From repository root, no required arguments, network or target execution:

```sh
python3 -B research/work-items/RE-005-i3929-serialization-rebuild-batch-cost/replay.py
```

Requires Linux x86-64, rustc 1.95.0, GNU objdump, Python, pyelftools and Capstone.
Exact compiler options are in `comparison.json`; objects use optimization 3,
overflow checks, edition 2021 and v0 symbols. Builds run serially (one job).
Transient outputs go under `work/`. `--record` regenerates only packet exports;
ordinary replay checks the manifest and exact committed observations/results.

Only newly compiled Rust fixtures run. Debug and optimized tests each cover
**324 cases**: all nine outcomes, nine retained counters including varint
boundaries and usize::MAX, and four cleanup capacities including zero and
usize::MAX. They assert zero initial counter, absent limit, counter offset 16,
exactly one encoder call, unchanged returned partial count, cleanup arguments,
and exactly one cleanup when applicable. Integer pointer sentinels are only
recorded by hooks, never dereferenced or freed.

Five compiled semantic mutants must fail: nonzero initial counter, wrong free
flags, wrong IO operand, wrong fixed allocation size, inverted zero-capacity
guard. Below whole-file guards, 133 non-relocation byte corruptions, 16 operand
corruptions, and eight table-target corruptions are rejected independently.
`offline.log` retains original passing output; `verification.txt` records
repository checks and two isolated absolute-path replays.

## Limits and next step

This is a complete **wrapper** comparison, not helper closure, a complete
batch serializer, allocator/error ownership proof, source-type identity, or
whole-node equivalence. Rust fixture cleanup hooks validate calls rather than
native frees. Unwind/LSDA, full error payload meanings, and the full header
encoder remain open. No full-scope gate or coverage percentage is requested.
Next: replace the explicit batch-encoder dependency with a fully qualified
executable header-and-payload implementation while retaining this wrapper ABI.

# RE-001 / #11362 / #3929 — ownership of `0x55ea030`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses below are original ELF virtual addresses. No captured code was executed.
New authored analysis code is MIT. No source implementation is reconstructed here.

## Finding

**Allocate this aggregate operation to `abci`, with `node-runtime` as its caller/user.**
This is an evidence-backed component inference, not recovery of the exact source
module, type parameters, trait, or method spelling. The instantiated role is the
layout-A state copy/reconstruction used to build the state for a layout-B node step.
Do **not** allocate all 40,220 bytes to `alloc::collections::btree::map` merely
because that is the only relocation-backed source-location path detected by this scan. The source-location
records identify inlined collection operations, not the owner of the aggregate.
Exact first-party source-method attribution remains unresolved.

This closes the path-count ambiguity for this address, not issue #11362 as a whole.
No registry, inventory, catalogue, or completion gate is changed.

## Observations

- Actual `.eh_frame` FDE at `0x135e998` describes
  `[0x55ea030, 0x55f3d4c)`, 40,220 bytes; file offset `0x55e9030`.
  The replay retains the FDE bytes, CIE/LSDA addresses and unmasked body digest.
  Sequential x86-64 decoding consumes all bytes: 6,222 instructions, no indirect
  jumps, one `ret` at `0x55f2876`. Unwind-described extent alone is not a proof of
  every semantic function boundary. Exception landing pads are included.
- The complete body contains **544 call sites**: 336 direct, 189 RIP-relative
  slot calls and 19 register calls. `calls.tsv` preserves each call's raw bytes,
  resolution class and target FDE. Register calls remain unresolved in this
  census; no helper closure or whole-function equivalence is claimed.
- A scan of all `.text` bytes for `E8` calls and `E9` tail jumps to the entry,
  with candidates validated by decoding from their containing FDE entry, finds
  **one call**, `0x5a6c058`, in `[0x5a6bfb0,0x5a6c8ec)`. No relative relocation
  points to the entry. This does not exclude arbitrary register-based calls,
  computed pointers or other address-taking forms.
- At `0x5a6c020` the caller saves its `rdi` in `rbx`; at the call it passes
  `rdi=rsp+0x1240`, `rsi=rbx`, `rdx=rsp+0x2b0`. It then allocates and copies
  **0x42c8 bytes** from the result, copies a separate **0xb70-byte** value and
  calls `0x548ce30` with those objects. The memcpy slot is relocation-resolved.
- The caller references `node/src/node.rs:608:9` and `:623:40` through actual
  relocation-backed location records. These locate the caller, not the callee.
- Across the entire callee, **92 RIP-relative LEAs** reference the same location
  record `0x64a3eb8`. Its RELATIVE relocation points to the length-90 path
  `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/map.rs`,
  line 306, column 46. Each LEA is immediately followed by a call through
  `0x64df830`, RELATIVE target `0x1680c10`. Each LEA has one direct incoming
  conditional branch; the replay lists every branch/load/call triple.
- The first example distinguishes the aggregate from one collection:
  `0x55ea17b` inspects source `+0x2f8`; its selected representation checks
  `+0x310`, loads `+0x300`, and branches at `0x55ea198` to the source-location
  block if that pointer is zero. Its other paths call `0x522f280` or
  `0x582cde0`. Many field-specific arms occur in the same outer FDE.
- The body also calls the five previously studied AgentTracker map helpers.
  The selected raw excerpt shows the first two calls; the complete census
  contains all five. A `0x168`-byte copy at `0x55f2043` writes destination
  `+0x3af0`, consistent with the independently replayed earlier field proof.
- The third argument is preserved at entry (`r14=rdx`). A selected later
  excerpt loads three 16-byte pieces through `[rsp+0x10]`, passes their stack
  image as `rcx` to `0x518d140`. Full reaching-definition analysis for this
  context is outside this packet. At `0x55f285a`, immediately before normal
  return cleanup, the function writes zero to output `+0x4278`. Therefore
  “clone” should not be promoted to an exact `Clone::clone` source signature.

The raw evidence is `selected-disassembly.tsv`, `rip-data.tsv`, `calls.tsv`,
and `measurements.json`. No operands or data bytes are normalized.

## Prior evidence and what is new

The prior `RE-010-node115-agent-tracker-selector-clone` packet proves the
selector-to-map-to-output transfer for five tracker fields, with fifteen byte
controls. `RE-008-abci-layout-selection-115` identifies the A/B state-box use;
`RE-017-abci-loader-handoff-115` traces the loader handoff. These are context,
not substitutes for this packet's fresh FDE/call/path/data measurements.
`RE-009-node115-expected-root-provenance` calls this address “deserialize”;
that label does not establish source ownership and should not override the
observed aggregate-copy call path. The prior sysroot census's `fp` verdict
is consistent with this allocation but is not used as proof.

New evidence is the complete, address-specific census and the explicit
separation of first-party aggregate ownership from 92 inlined stdlib location
references. The packet does not claim that all state fields have been traced.
Source/check revisions and hashes of context files and parser dependencies
are in `environment.json`.

## Replay and validation

From the repository root:

```sh
python3 research/work-items/RE-001-i11362-w06-state-copy-owner/replay.py
(cd research/work-items/RE-001-i11362-w06-state-copy-owner && sha256sum -c MANIFEST.sha256)
```

Requires Python 3 and Capstone; uses the existing repository's static ELF/FDE
parsers, identified by hash in `environment.json`. The default replay is
read-only and compares regenerated measurements with committed files.
`--write` regenerates only the four derived evidence files in this packet.
It rejects a wrong target digest; three in-memory byte mutations independently
break decoded entry-argument or output-store checks. These are static evidence
controls, not vulnerability tests or executable mutants.

Exact tool versions, options, check commands and outcomes are retained in
`environment.json` and `checks.txt`. `make doctor`, `make verify` and
`make reproduce` passed on the assigned checkout; verbose logs remain in
ignored `work/w06-*.log`. Full suite/catalogue checks are assigned to the
coordinator. No Rust build or equivalence claim is made.

## Limits and next question

The stripped body has no recovered exact source symbol or direct first-party
source-location record. Consequently a precise first-party source file/method
cannot be asserted from the measured evidence; `abci` is a component allocation,
not a substitute for that missing source identity. The caller's node.rs path
must not be transferred to the callee. Callee internals, all normal/exception
paths, all register calls, arbitrary indirect callers, generic type spelling
and byte-equivalent reconstruction remain open. No completion gate is requested.

Next bounded question: establish the meaning and destination of the extra
context passed through `0x518d140`, and the source semantics of the output
`+0x4278` reset. That can distinguish an application-specific state-copy method
from generated cloning without guessing a source name.

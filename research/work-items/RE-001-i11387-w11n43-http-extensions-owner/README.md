# RE-001 / #11387 / #3929: HTTP extensions merge ownership

Component: RPC dependency attribution (foundation / vendored crates).
Target: Linux x86-64 hl-node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `d448906aa8ddf1433cf75a57e8d4757c278f0a54`, coordinator w11 snapshot.
Only this new packet is changed. New driver, model, tests and verifier are MIT.

## Bounded result

The previously unresolved helper at ELF VA **0x2e55800** is consistent with
HTTP `Extensions::extend` using an optional boxed map, `TypeId` identity hashing,
and replacement of values having the same type. Compiled alternatives with
`RandomState`, an unboxed map, and replacement of the entire map fail the
combined discriminators. This resolves the helper's structural attribution
among these candidates, **not its exact crate version or whole-function bytes**.
The public-source and independent model bodies are 1,276 bytes, versus the
complete target FDE's 1,346. The extent mismatch remains a negative result.

The existing `RE-002-node115-dep-vendored-crates-jsonrpsee-core-proof` packet
identified the batch-response builder's call to this address but explicitly
left extension-merge ownership unresolved. This packet examines that callee.
It does not repeat the builder's length-limit recovery. The address has no
window overlapping it in the coordinator snapshot's byte-window shards.
Other packets mention the address as an xref. No claim is made about work
queued outside this snapshot. Hyper and the reserved addresses are excluded.

## Observations

`result.json` retains the actual target bytes, compiled candidate bytes,
source hashes, FDE header, comparison results and corruption controls.
`target.disasm.txt` contains a complete linear Capstone decode of the FDE;
all internal direct branch destinations are instruction boundaries. This
checks the parsed FDE extent, not every path's feasibility or unwind semantics.

* FDE at `.eh_frame` offset `0x50cbb4` starts at `0x2e55800` and has extent
  `0x542`. The replay parses actual CIE/FDE records from the authenticated ELF.
* `0x2e55811` tests the incoming pointer in RSI. A null pointer jumps to the
  return epilogue. `0x2e55819` loads the destination's first word. Its null
  branch lands at `0x2e5585b`, storing the incoming pointer and returning.
  This establishes an empty-destination ownership transfer without iterating.
* The nonempty path walks a table with 32-byte entries. The two key words at
  entry offsets -32/-24 are compared, while offsets -16/-8 hold a value and
  vtable pointer. On duplicate keys, `0x2e55a50..0x2e55a61` replaces the value
  pair before dropping the old value through its vtable and deallocating it.
* `0x2e55b0e` loads the second key word into RBP; `0x2e55b32..0x2e55b4b`
  forms the seven-bit control fingerprint from that word shifted by 57 and
  reuses the word as the bucket hash. There are no hash rotations in this
  function. The public `IdHasher` stores the value passed to `write_u64`;
  these instructions fit the compiler's `TypeId` hashing and 128-bit equality.
* The caller replay follows the builder's RIP-relative indirect call through
  its actual `R_X86_64_RELATIVE` slot to this callee. That call relationship is
  supporting context, not a new caller-recovery claim.

## Source and compiled discriminators

The official local source input is the unchanged MIT OR Apache-2.0
`http-0.2.12/src/extensions.rs` under
`RE-015-node115-info-api-identity-batch-10/harness/vendor/`. Its Cargo manifest,
source and both licenses are hash-bound in `result.json`. It is included by
path, not copied or modified. No registry cache, download or network is needed.
The independently authored `Recovered` model describes the observed ownership
and map behavior. It is an experimental candidate, not a production integration.

Each candidate is compiled separately with rustc 1.95.0, edition 2021,
opt-level 3, overflow checks, object emission and default unwind behavior.
An object-only allocator adapter emits the alignment-dependent `sdallocx`
calling shape seen in the target. It is never linked or executed; runtime
unit tests use Rust's normal allocator. No target bytes are placed into code.

| Candidate | Full emitted function | Discriminator result |
| --- | ---: | --- |
| Public HTTP 0.2.12 extensions | 1,276 bytes | Compatible |
| Independent identity-hashed optional boxed map | 1,276 bytes | Compatible |
| Optional boxed map with RandomState | 1,665 bytes | Rejected: hash rotations |
| Identity-hashed unboxed map | 1,177 bytes | Rejected: absent optional ownership-transfer entry |
| Whole-map replacement | 59 bytes | Rejected: absent per-entry merge/hash |

The seven-instruction hash discriminator at target +0x332 is raw-equal to
the corresponding 28-byte sequence in both compatible compiled candidates,
with no masked operands. This is a bounded discriminator, not a function match.
The replay records all features for all candidates, not just the rejection
reason. Two fresh builds agree on candidate bytes and relocation records.
The public and independent bodies are also raw-equal to each other in both
builds. The additional public-source versus independent-model check masks only recorded four-byte
PC-relative object relocations and requires no differences elsewhere. This
comparison is **between source builds**. Neither is an equal-extent target
match; the replay does not align, truncate, pad or score them against the target.

The first exploratory public-source build with the default Rust allocator was
1,301 bytes; the allocator adapter produced 1,276. An opt-level 2 experiment
produced 1,258. Combining multiple candidates into one compilation changed
inlining and produced a 1,306-byte public body. Those attempts did not close
the target mismatch. Final candidate builds are isolated and independently
replayable; no compiler option search is represented as a target build pin.

## Replay and controls

From repository root:

```sh
python3 research/work-items/RE-001-i11387-w11n43-http-extensions-owner/replay.py
(cd research/work-items/RE-001-i11387-w11n43-http-extensions-owner && sha256sum -c MANIFEST.sha256)
```

Requires the authenticated artifact, existing licensed source file, Python with
Capstone/pyelftools, binutils, and installed rustc 1.95.0. There are no required
arguments. Builds and transient output stay in the packet's ignored `.build/`.
Only new test executables run. The captured node and visor are only read.

Each of two test builds runs five tests: the unchanged upstream test plus
four independent tests. These cover 256 combinations of key presence and
allocated-empty/unallocated states, preserved disjoint keys, incoming-value
replacement, exact pointer transfer to an absent destination, no-op empty
source, and one drop for a displaced value plus one for the retained value.
Whole-map replacement is a behavioral negative control. These are source-model
and public-source checks, not captured-node execution or a differential oracle.

Four in-memory target corruptions are rejected: incoming JE to JNE, fingerprint
shift 57 to 56, ownership-transfer store to load, and truncating the final
instruction. Mutation controls bypass the whole-file digest to test the
structural checks themselves. Target file, source imports and prior evidence
are untouched. The replay also rejects digest drift, incomplete decode,
internal jumps into instructions, and duplicate/changed FDE bounds.

## Limits and next question

Ownership is an inference supported by compiled structure, the official source,
and the RPC caller. Other implementations can share these structures. HTTP
1.x versions, private changes, or unrelated code with the same map design are
not excluded; 0.2.12 must not become an exact dependency lock pin from this work.
Only the existing HTTP 0.2.12 source was used; no alternate HTTP release was compiled.
No claim of a full target Rust function match, resolved allocator implementation,
helper/data/relocation closure, whole ELF identity, or progress-gate completion.

The target has different register allocation, stack layout and iterator control
flow. Next resolve that residual with a licensed alternate HTTP source/build
context, while retaining the current negative full-extent comparison.

## Evidence

Change types: non-ui.
Test results: see `checks.txt` and `replay.log` for the actual checks on this
base plus packet; two fresh Rust builds and static target comparisons.
Proof of change: a formerly unnamed RPC helper now has tested structural
ownership discrimination against three compiled alternatives, with the full
byte mismatch preserved.
Runtime logs: `replay.log` and the test output embedded in `result.json` contain
only newly compiled offline probes. No captured execution occurred.

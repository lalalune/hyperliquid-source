# RE-012 #3927: constructor-temporary error cleanup

Component: node-runtime, dependency ownership edge. Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `120f0989056f10690d71bf72f5fde8537d040ba5`. New code is MIT.
Coordinates are linked ELF virtual addresses; ends are exclusive.

## Question and distinct increment

Reconstruct the complete local cleanup at **0x29f18a0..0x29f192b**, reached
from the constructor's direct call at **0x2a0227f**, passing its stack aggregate
via `mov rdi,rsp` at 0x2a0227c. The constructor FDE is
0x2a02200..0x2a02292. This is the lowest-address unreconstructed executable
helper/caller in worker 11's earlier error-dispatch packet: its lower-address
callee 0x2325e00 already has a published-source comparison. The earlier packet
observed ownership but explicitly supplied no Rust implementation. This packet
adds independently authored Rust, full source-body and exception-table comparison,
and target-derived tests with source corruption controls. It does not repeat
or claim the prior receiver-dispatch analysis as new evidence.

Overlap review: all-branch #3927 history, prior bind-unwind, terminal-unwind,
error-dispatch, runtime-low-sampler-key, high-writer-cleanup and high-snapshot-job
packets, current byte-window shards and seed catalogue. No registered window
starts at 0x29f18a0; no other README or Rust source mentions its address except
the earlier error-dispatch packet. Seed catalogue contains no inferred seeds.
Pre-commit fetch reviewed main `bbd8cc95f37f919e20dd2ab3cdd61108fdebb468`;
its new connect-cancellation packet covers 0x2caaf60, not this helper.
The existing constructor, vector drop, retry cancellation and I/O error drop
comparisons are dependencies, not new work credited here.

## Observations and implemented contract

The entire actual FDE is 139 bytes, fully decoded with original instruction
bytes in `raw.txt` and `observations.json`. Internal direct branch destinations,
LSDA ranges and landings are checked against instruction boundaries.

* Dword +8 other than 2 bypasses auxiliary cleanup.
* For outer tag 2, dword +48 values 0/3 call 0x2325e00 on argument+16;
  value 2 skips that call. Other values invoke the diagnostic.
* Capacity at +16 is **reloaded after** the frame helper returns. Nonzero
  capacity releases pointer +24 with size `capacity * 56` modulo 2^64 and
  EDX=0, through RELATIVE slot 0x64df4a0 → 0x635de30.
* The ordinary continuation tail-calls 0x29eca70 on argument+56. There is
  no enclosing 64-byte allocation release; this is a temporary aggregate.
* Diagnostic arguments bind to 0x602708, length 121, and Location 0x64450b8;
  slot 0x64df6b8 resolves to 0x1680e80. Diagnostic unwind lands at 0x29f190e,
  drops argument+56, then resumes at 0x63f0a50. Unwinding from that drop
  reaches slot 0x64df4c0 → 0x1680cab. The frame-helper and allocator calls
  have no local I/O cleanup landing. Absence of cleanup does not prove a
  callee cannot unwind.

`temporary_drop.rs` implements all these local branches using opaque initialized
storage, declared external dependencies, wrapping size multiplication, and a
Rust Drop guard scoped only to the diagnostic branch. It does not invent
implementations for the allocator, frame elements, I/O error or diagnostic.
Tests substitute event-recording doubles; no real allocation is freed.

## Comparison and independent checks

Two builds from source copies in different fresh directories produce identical
objects. The complete STT_FUNC is **157 bytes versus 139 target bytes**.
The result is **extent-mismatch; zero identity credit**, with no masks,
transplantation, source padding or aligned-byte denominator. `comparison.json`
retains both body hashes, object/source hashes, all compiler relocations and
build flags. `raw.txt` preserves complete original and compiled instruction
bytes. The Rust source uses PIC external declarations; extra GOT loads,
call forms and register allocation differ. Original source types, linkage and
compiler settings are not recovered. An initial 131-byte static-relocation
probe also failed extent and placed a cleanup guard too broadly; it was rejected,
not counted. The final source deliberately models only target-local cleanup.

Source LSDA is parsed from the fresh object. Checked call/landing offsets are
0x25→0, 0x48→0, 0x7b→0x7f and 0x89→0x97: frame and allocator propagation,
diagnostic cleanup, and secondary cleanup failure, respectively. These match
the target's local ownership distinctions, not its byte layout or complete CFI.

The static oracle is derived from the explicit instruction and LSDA obligations;
it is not captured-code execution or emulation. **1,305 Rust trace cases** cover
outer/inner tags (including u32::MAX), zero/nonzero and high-bit capacities,
wrapping size arithmetic, changed capacity after frame cleanup, ordinary I/O
unwind, frame-helper unwind without local cleanup, and diagnostic unwind.
A separate independent double-unwind test must terminate with SIGABRT; core
files are disabled. Extreme capacities are arithmetic contract controls,
not assertions that such allocations are reachable in the node.

Controls reject every one-bit-per-byte mutation across all 139 original bytes,
two truncated windows and three slot redirects (144 controls). Full decoded
record equality supplements semantic checks; this is not 139 separate semantic
proofs. Five independently compiled source mutations must fail the trace test:
caching capacity before the helper, stride 55, freeing zero capacity, wrong
outer tag, and omitting diagnostic cleanup. The oracle is bounded to the
observed local contract; it does not prove arbitrary object validity.

## Replay and validation

From repository root, without arguments and without rewriting tracked files:

```sh
python3 research/work-items/RE-012-i3927-node-runtime-ownership-temporary-drop/replay.py
```

Requirements: Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0 (59807616e), GNU objdump 2.42. No new dependencies, Cargo graph,
network access or target execution. Builds run sequentially. Temporary artifacts
are under ignored work/round8-11 and are removed after replay. `--record` is an
explicit authoring mode; ordinary replay only reads packet files.

See `validation.txt` for exact commands and outcomes. The root make doctor,
verify and reproduce checks are logged under work/round8-11. Full-suite and
catalogue verification remain coordinator-owned. No shared files or gates change.

## Remaining gaps and assumptions

Valid aligned initialized 64-byte storage and external helper contracts are
preconditions. The allocator declaration assumes a non-unwinding allocator;
behavior if that external contract is violated is not modeled. The declarations
expose dependencies rather than establish their
transitive identity. The diagnostic is modeled as non-returning and its source
Location is passed opaquely. Imported source bodies are not copied. This packet
establishes a complete **local** helper model, not a linked production destructor,
whole poll identity, runtime behavior equivalence, complete unwind/CFI identity,
or full node identity. Both listener bind polls remain unmatched.

Next question: recover source/linkage conditions producing direct internal calls
and direct RIP-relative data addresses in the 139-byte helper, while retaining
the now-tested selective unwind cleanup and post-helper capacity reload.

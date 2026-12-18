# RE-001 / #11388 / #3929: Hyper connector shared release

Worker 33; new target `0x2e8a280..0x2e8a2eb` (ELF virtual addresses).
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `2e068446739e6ef1ffb577b2d4774b5cbfa41ed2`, coordinator w13 snapshot.
Component: transport / private `hyper-fork` dependency used by EVM RPC.
Only this new packet is changed. No acceptance gate or numerical coverage credit
is requested. This is independent MIT Rust, not recovered proprietary source.

## Bounded result

The complete 107-byte native helper now has an independently authored Rust
candidate with an equal extent and identical instruction bytes except four
validated relocation operands. The 12-byte exception table is exactly equal.
The helper conditionally destroys a payload, releases one weak reference and
conditionally calls the allocation-release boundary. The weak release also
runs when payload destruction unwinds. `candidate.rs` implements this with an
RAII guard, an atomic counter and explicit external boundaries.

Before this packet, the root byte-window registry and every referenced shard
contained no overlapping comparison for this address. The existing client
census mentions the address as a callee. Existing wave20 teardown/format and
collection-link records also reference it; the deque-cleanup finite comparison
records its 107-byte hash and decrement/free sites, without an independent
complete candidate for this body. Those observations are retained as prior
leads, not claimed as new findings here.
Searches of existing Markdown/Rust and address records were used to avoid a
repeat. The previous worker result at `0x2e7bfc0` is deliberately excluded.
No existing source is edited, so no existing packet dependency is invalidated.

## Raw observations

`target.json` pins the complete target digest and exact focused byte records;
`target.asm` preserves GNU objdump output. The replay reads the original ELF,
checks its digest, rechecks every span and relocation, and decodes the caller
from its FDE start to validate instruction membership.

* FDE at `0x11b8214`, CIE at `0x103d604`: start `0x2e8a280`, extent 107,
  LSDA `0x28d44c`. All paths and the cleanup landing pad are within this extent.
* The input points to a pointer. The allocation has a counter at offset 8,
  a presence word at 48 and payload address at 56. Zero presence bypasses drop.
* Direct call `0x2e8a292 -> 0x2e8ac00` handles the payload boundary. Both weak
  release paths use `lock dec [rbx+8]` and free only on the zero result.
* Both allocation calls use GOT slot `0x64df4a0`, relocated to `0x635de30`,
  with arguments `(allocation, 160, 0)`. Interpreting the last argument as an
  alignment logarithm is an inference; its observed value is zero.
* The cleanup landing pad starts at relative offset `0x43`. Its terminal call
  is `0x63f0a50` (`_Unwind_Resume@plt`). The LSDA call-site interval is
  `[0x12,0x17)` and maps exactly to that landing pad.
* The fork caller has FDE `0x17457f0..0x17480df`. Instructions `0x1746aea` and
  `0x1746b4d` call GOT `0x64dfd80`, relocated to the selected helper. In that
  same caller, `0x174684a` loads a panic location whose relocated string is
  `z_forks/hyper-fork/src/client/connect/http.rs`, line 558 column 85.

This establishes a helper used by the private connector, not exclusive fork
ownership of a generic Rust monomorphization. The original type name and
meaning of the opaque fields are unresolved. Existing stand-in layout labels
for the payload callee do not establish its original source type.

## Build and comparison

From the repository root, with the authenticated artifact present:

```sh
python3 research/work-items/RE-001-i11388-w13n33-hyper-shared-release/replay.py
(cd research/work-items/RE-001-i11388-w13n33-hyper-shared-release && sha256sum -c MANIFEST.sha256)
```

The no-argument replay needs Python 3.12, pyelftools and Capstone 5.0.7, plus
installed Rust 1.95.0 (`59807616e`, LLVM as provided by that toolchain).
It uses direct rustc, no Cargo graph, no package download or registry path.
Flags: `--edition=2021 -C opt-level=3 -C panic=unwind`; comparison also uses
`--crate-name candidate --crate-type=lib --emit=obj`. Temporary products stay
inside the packet and are removed on completion. Only newly compiled test
executables run. The captured ELF is parsed and disassembled, never executed.

The initial candidate exported the payload boundary and produced a 108-byte
body with an indirect call. This was an extent mismatch, not a match. Giving
that independent boundary internal Rust linkage generates the observed direct
call without assembly or binary patching. The final 107-byte body is retained
as hex in `replay.log`; its raw differences are retained there as well.

Normalization is limited to four 4-byte fields at offsets 19, 55, 95 and 103.
The candidate ELF must contain the corresponding PLT32/GOTPCREL relocations,
correct symbol roles and addends of -4. The target operands must independently
resolve to the payload callee, both allocation GOT slots and unwind PLT above.
No branch, opcode, displacement into a structure, or constant is masked.
The candidate boundary wrapper is **not** claimed to reproduce `0x2e8ac00`.
Allocator and unwind implementations are also outside the body comparison.

## Offline controls and limits

`replay.py` interprets the disassembled instructions as data to derive event
and counter expectations. `tests.rs` executes only the independent Rust,
with payload/allocation event hooks and real Rust panic/catch-unwind. It checks
pointer arguments, allocation arguments, remaining counters, event order and
unchanged neighboring bytes. No target instructions are mapped executable.

The 596 cases cover zero/nonzero/high-bit presence words, weak counts 1 and 2,
large counts, and payload normal/unwind paths. Zero weak counts are deliberately
invalid-state arithmetic controls (wrapping decrement); they do not establish
valid Arc construction. Fixed-seed cases extend these boundaries. The tests
reject 107 one-byte target corruptions, truncated/extended extents and three
independent Rust mutations (presence inversion, wrong last-weak threshold,
wrong allocation size). Target operand corruption is rejected even in masked
fields. Expected-vector SHA-256 is recorded in the raw replay log.

Root and isolated replays have byte-identical output. The second copy was at
`work/w33-isolated-shared-release/`, containing only this packet and a copied
necessary artifact at the conventional relative path. It uses no historical
Git objects or shared crates.

The target's sentinel-pointer check occurs **after** dereferencing its input;
passing the all-ones pointer to the entire helper is not a valid input and is
not tested by dereferencing such a pointer. The memory model is single-threaded:
atomic machine instructions match, but concurrency and allocator behavior are
not dynamically validated. Acquire/release orderings are an independent source
choice consistent with the x86 instructions, not a recovered original ordering.
FDE/CIE identity and exact LSDA are checked; full unwind integration, payload
semantics, helper closure, original types, whole-ELF linking and end-to-end EVM
behavior remain open. Next: recover the concrete payload behind `0x2e8ac00` and
validate its call/data closure against the connector allocation sites.

## Evidence

Change types: non-ui.
Test results: `replay.log` and `isolated-replay.log` record the complete static
comparison, boundary tests and negative controls. `make doctor verify` and
`make reproduce` passed. The coordinator owns the sharded full test suite; no
unsharded `make test` was run. Repository consistency status is in `checks.log`.
Proof of change: a previously unregistered complete helper has a reproducible
independent Rust comparison; original raw observations and boundary gaps remain.
Runtime logs: offline independent-code results only; no captured execution.

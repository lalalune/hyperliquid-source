# RE-001 #11390 / #3929: LocalKey stack-job publication at 0x4f0d500

Worker 39; foundation / rust-std thread-local monomorph with Rayon closure.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `e1809c5c0c0feef690aaab3cecda7ae7914f8964`, coordinator/w13.
Only this new packet is changed. No target execution or network operations.

## Question and result

Can the previously unregistered complete FDE at ELF VA
`0x4f0d500..0x4f0d6a8` be reconstructed with its TLS access, stack-job publication,
atomic wake decision, result extraction, and cleanup boundaries?

The independent MIT Rust candidate compiles to **421 bytes; the target is 424**.
The full raw comparison fails, with no masks, truncation, assembly, byte
transplants, or registry changes. Nine offline boundary tests pass. This is a
**partial recovery**, not equivalent code or a recovered concrete generic type.
No numerical coverage credit or full-scope gate is requested.

Discovery scanned small unregistered FDEs for RIP-relative references to actual
`std/src/thread` or `std/src/time` location records. The selected address has
no catalogue-window overlap at this base. Existing thread-RNG census references
were excluded, as were previously worked `0x4e391b0`, `0x4f0a400` and reserved
`0x3eca790`. A repository search found no existing README for this body.
This packet does not claim that its inlined Rayon operations are std-owned.

## Observations

Coordinates are ELF link-time VAs, not runtime addresses. `observations.json`
retains exact bytes, target digest, the focused FDE/call/location records,
comparison result, and focused catalogue labels. `replay.log` includes the whole
424-byte disassembly and the native candidate with actual relocations.

- The actual FDE is at `0x130a760`, CIE `0x103d604`, LSDA `0x381bfc`.
  Replay decodes it from `.eh_frame`, checks the complete body hash, decodes
  every byte and verifies all intra-body branch destinations. An FDE alone
  would not establish function ownership; here the full CFG has a normal
  return, panic blocks, and the cleanup/resume tail.
- Entry arguments observed: return storage in RDI, TLS accessor pointer in RSI,
  capture word in RDX, and pool pointer in RCX. The accessor receives null in RDI.
  A null return reaches location `0x649f858`, resolving to official compiler
  `59807616e1fa2540724bfbac14d7976d7e4a3860`'s
  `std/src/thread/local.rs:479:25`.
- The 56-byte stack job holds the latch pointer, capture word, and a 40-byte
  result region. Its result's second word starts at `0x8000000000000001`.
  The callback address is `0x56615f0`; its full 514-byte FDE is hashed, but its
  concrete closure semantics are not reconstructed.
- Pool words at +0 and +0x80 are loaded before injector push and XORed. After
  push, a locked stack OR implements a fence. A load/CAS loop on pool +0x170
  ensures bit 32 is set. An already-set bit skips the CAS.
- Low/high 16-bit state fields are compared; high < low takes subtraction
  overflow panic at Rayon `sleep/counters.rs:258:9`. Wake is skipped for low=0,
  or when the pre-push XOR is below 2 and high differs from low. Otherwise the
  wake helper receives pool+0x158 and count=1. The latch wait/reset follows.
- Result-word values at or below `0x8000000000000000`, plus
  `0x8000000000000002`, take the ordinary result-copy path. Value
  `0x8000000000000003` takes panic resumption using the following two words.
  Other high values take `internal error: entered unreachable code` at
  Rayon `job.rs:230:32`. The emitted subsequent TLS-sentinel check is retained.
  Invalid tag tests describe instruction-level classification, not valid Rust
  values for an unknown original enum.
- LSDA call-site rows establish a cleanup pad at +397 for push, wait, wake and
  subtraction-overflow paths. The cleanup helper call has a double-panic pad
  at +418. Result-unwrapping panics and the TLS access-error call have no job
  cleanup landing pad. The replay retains and decodes the exact 52 LSDA bytes;
  it does not claim to reconstruct the entire exception personality.

## Callee identities and ownership limits

The replay checks every statically resolved call destination, actual RELATIVE
GOT addend, and full helper FDE/body hash. The `_Unwind_Resume` edge is checked
against its PLT jump and dynamic-symbol relocation. The initial indirect TLS
accessor is supplied by the caller and remains unresolved.

Focused existing comparison labels corroborate `0x5bbfe20` as crossbeam-deque
injector push, `0x5bc0b40` as Rayon LockLatch wait/reset, `0x5bc0d90` as Rayon
worker wake, and `0x5bbebc0` as Rayon panic resumption. These labels are inherited
attribution evidence, not newly recovered symbols. The exact address binding
and helper bytes are independently revalidated. The older label "held lock
access panic" at `0x5c9d1c0` is retained verbatim in the raw record; the caller's
location establishes the TLS access-error context, rather than that broad label.
`0x4f2f520` is an observed cleanup callee; its concrete ownership type is unknown.
Core panic, subtraction-overflow and cleanup-panic destinations are also pinned.

Licensed local Rayon 1.12.1 `registry.rs`, `job.rs`, and sleep-source excerpts
corroborate the StackJob/LockLatch interpretation. Their precise line excerpts
and hashes are frozen in `observations.json`; `rayon-LICENSE-MIT` retains the
license. This does not establish whether target Rayon was 1.12.1 or 1.13.0.
No vendor source or pre-existing pinned file is modified. New model/replay/docs
are independently authored under MIT; the model does not copy upstream code.

## Independent Rust and assumptions

`model.rs` represents the complete observed control flow with explicit imported
Rust helper boundaries. Layout representatives name only evidenced offsets;
they are not recovered original type definitions. The compile-only candidate
leaves injector, callback, latch, wake, cleanup and panic helpers unresolved.
Tests substitute deterministic single-threaded fixtures for those helpers;
no worker threads, services, clocks or captured binaries are run.

Atomic field offsets and operations are observed, but x86 bytes do not establish
all original Rust memory-order choices. The model selects a SeqCst fence/CAS
and relaxed loads. Inactive result payload words are initialized to avoid
undefined reads in this ABI representative. Original enum niches, captured
ownership, callback implementation, dynamic TLS accessor identity, and async
publication memory safety remain open. It is not safe to link this opaque model
to real runtime helpers based on the present evidence.

The compiler emits different helper call forms, panic-location records, stack
allocation and register choices. Entire raw candidate bytes, object hash and
relocation listings are retained. Log line-end whitespace is trimmed for Git checks; no instruction bytes or comparison fields are normalized. No positional matching percentage is used
for unequal extents. Two separate builds produce identical complete objects.

## Reproduce

At repository root, through the assigned execution controller:

```sh
python3 -B research/work-items/RE-001-i11390-w13n39-localkey-atomic/replay.py
(cd research/work-items/RE-001-i11390-w13n39-localkey-atomic && sha256sum -c MANIFEST.sha256)
git diff --check
```

Replay requires no arguments. It uses authenticated target ELF data,
`tools/fde_extents.py` and `tools/elf_index.py` (exact hashes pinned), Python
3.12.3, pyelftools 0.33, Capstone 5.0.7, GNU objdump 2.42, and official installed
Rust 1.95.0 (`59807616e`, LLVM 22.1.2). Commands and versions are in the raw log.
Build: `rustc +1.95.0 --edition=2021 --crate-name candidate -C opt-level=3
-C panic=unwind --crate-type=lib --emit=obj model.rs -o candidate.o`.
Tests replace the final crate/output options with `--test model.rs -o tests`.
No Cargo manifest or synthetic dependency graph is needed for this std-only
single-file candidate. Build outputs are temporary and removed on completion.

Boundary tests cover layout, state bits, 16-bit counter boundaries and underflow,
XOR thresholds, absent TLS, result-tag boundaries, five-word result forwarding,
wake/wait order, and exactly-once cleanup on boundary panics. Four compiled
mutants (wake threshold, publication bit, lost payload, omitted cleanup) fail.
Static controls reject all 3,392 single-bit caller mutations, two extent changes,
ten call-operand mutations, and seven GOT-addend mutations. These controls
validate checks and the model, not captured runtime behavior or concurrent CAS
retry behavior.

## Evidence and remaining work

Change types: non-ui.
Test results: `make doctor verify` and `make reproduce` passed. Replay passes
nine Rust tests and all specified negative controls. Two isolated repository
roots containing only this packet, target ELF and two decoder files also pass
(`isolated-replays.log`). Manifest and diff checks pass. No unsharded repository
test run was performed, per assignment; shared catalogue generation is untouched.
Proof of change: an unregistered complete FDE now has independent whole-body
Rust, a full failed native comparison, decoded cleanup ranges, and repeatable
boundary/corruption checks. This is additional reconstruction evidence, not a
repeat of the prior localkey-dispatch packet.
Runtime logs: `replay.log` contains only static analysis and source-built offline
test output. `checks.log` records repository checks; `isolated-replays.log`
records portability checks.

Still missing: exact generic result/capture types and ABI, actual helper link
closure, callback and accessor semantics, memory-model validation, byte equality,
and integrated node equivalence. Next bounded question: identify the result's
Arc/optional-buffer ownership from the callback and cleanup FDEs, then compile
that real Rust type without changing target bytes or concealing relocations.

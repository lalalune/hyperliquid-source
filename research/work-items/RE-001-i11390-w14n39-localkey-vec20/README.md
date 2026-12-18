# RE-001 #11390 / #3929: LocalKey vector caller at 0x4e37090

Component: foundation, std thread-local access in a mixed caller. Worker 39.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base inspected: `75ac873a2a21732445f18a81b10253ae1b1e398e`, coordinator/w14.
Only this new packet is changed. Independently authored code/documentation: MIT.
Official installed Rust 1.95.0 standard libraries supply Rc, Vec and LocalKey
(MIT OR Apache-2.0); no third-party source, inferred source or captured code is
used to construct the candidate. No Cargo dependencies or fabricated graph.

## Bounded result

Previously no complete Rust candidate was found for the unregistered 221-byte
caller `0x4e37090..0x4e3716d`. This packet builds the entire caller model,
checks its complete target FDE and every call destination, and tests the
ownership boundary on return and unwind. **The candidate is 222 bytes and does
not match.** No normalization, comparison registration, numerical credit or
acceptance gate change is requested. It is a partial recovery, not a complete
thread library function or a recovered reorder implementation.

Prior `RE-001-node115-thread-rng-site-census` lists the TLS getter edge and
`RE-001-node115-thread-rng-draw-u32` names this consumer. Those observations
are background, not new contributions. The new work is the complete compiled
caller candidate and its ownership tests/comparison. The selected address is
not either prior worker target `0x4e391b0` or `0x4f0d500`; it is not reserved
`0x3eca790`. Selection checked the current catalogue for overlapping windows
and searched packet README/Python records. `focused.json` retains the precise
empty overlap result and base, plus only the relevant callee identity records.
No changing catalogue or shared crate is pinned as an input.

## Observations

Addresses are ELF link-time virtual addresses. Target body, all direct callee
bodies with FDEs, raw FDE hashes, CIE offsets and resolved calls are recorded
in `focused.json` and independently checked by `replay.py`. Pyelftools decodes
the actual `.eh_frame`, not a seed list. The full caller decodes without gaps;
its return and both cleanup paths lie inside the FDE. `unwind-review.json`
records the independent repository FDE decoder's FDE/CIE/LSDA addresses;
the replay authenticates the raw FDE that contains this encoding. LSDA action
semantics are not proved equivalent.

- Input RSI points to three vector words; RDI is return storage. Pointer and
  length at +8/+16 are retained before TLS access. Success copies all three
  words and returns RDI. The exceptional deallocation size is capacity * 20.
- TLS slot is FS:-0x4a8; state byte is FS:-0x4a0. State 1 takes the initialized
  path. Otherwise `0x5bb9340` receives the slot and zero initializer argument.
  A null result reaches the access panic.
- The borrowed box's first word is incremented; wrap to zero reaches `ud2`.
  The cloned handle is passed by mutable reference to `0x57e91c0` with the
  vector pointer and length. Its FDE is 398 bytes. Its concrete source/type
  identity remains unresolved; it is an external boundary in the candidate.
- Strong count is decremented on both normal and unwind paths; zero calls
  `0x5bb99c0` (prior raw-matched Rc::drop_slow). Unwind then releases vector
  storage if capacity is nonzero. This is the new candidate's ownership scope.
- The access-panic location at `0x64bd6e0` resolves through actual RELATIVE
  relocation to Rust commit `59807616e1fa2540724bfbac14d7976d7e4a3860`,
  `library/std/src/thread/local.rs:479:25`. This anchors LocalKey::with;
  it does not establish std ownership for the complete mixed caller.
- All eight call sites are resolved: reorder `0x57e91c0`, Rc drop-slow
  `0x5bb99c0` twice, TLS initializer `0x5bb9340`, access panic `0x5c9d1c0`,
  jemalloc `_rjem_sdallocx` `0x635de30`, `_Unwind_Resume` PLT `0x63f0a50`,
  cleanup panic `0x1680cab`. The replay verifies the PLT dynamic symbol,
  all GOT addends and target body/FDE hashes. Prior labels are observations
  from focused catalogue records, not fresh source attribution proofs.

## Implementation, assumptions and gaps

`model.rs` uses an actual LocalKey and Rc with a 352-byte opaque payload,
plus `Vec<[u8;20]>`. These are ABI representatives, not recovered private type
names. The target allocation size/element stride motivate these shapes; the
payload contents and actual vector element type remain unknown. The candidate
uses actual standard-library drop and unwind behavior. It calls unresolved
Rust `initialize` and `reorder` boundaries in the compile-only object.

Tests substitute a zero-filled opaque allocation and deterministic reversal
fixture. They test caller contracts, not target shuffle behavior, randomness,
TLS teardown, scheduling, or target execution. No entropy generation, thread
creation, crypto, chain action, or artifact execution occurs. Strong-count
abort and destroyed TLS are statically observed but not executed by tests.

Both entire byte strings, full candidate disassembly/relocations and all
positional differences are retained in `replay.log`. Extents differ; positional
differences are diagnostic, not aligned-byte credit. Unlinked candidate TLS
uses TLSLD/DTPOFF relocations while the target has linker-relaxed FS accesses.
The candidate retains Rust allocator dispatch whereas target cleanup calls
jemalloc directly; imported helper calls and register allocation differ.
No source-path spoofing, assembly, byte patching, or masking hides these gaps.
The main candidate object is never linked or executed.

## Reproduce and controls

At repository root (through the authorized `./run` controller):

```sh
python3 -B research/work-items/RE-001-i11390-w14n39-localkey-vec20/replay.py
(cd research/work-items/RE-001-i11390-w14n39-localkey-vec20 && sha256sum -c MANIFEST.sha256)
git diff --check
```

Requires hydrated #115, Python 3, pyelftools, Capstone, GNU objdump and installed
`rustc +1.95.0`. Exact versions and invocations are in replay code/log. Build:
`rustc +1.95.0 -O --crate-type=lib --emit=obj` with temporary path remapping to
`/packet` solely for reproducibility; two whole objects must be identical.
Tests use `rustc +1.95.0 -O --test` and `--test-threads=1`. Temporary output
stays under this packet and is removed. The target is always read as data.

Five positive tests cover empty/single vectors, nonempty content and allocation
preservation with spare capacity, repeated balanced clone release, balanced
release on helper panic, and representative dimensions. Three compiled mutants
(leaked clone, omitted helper, changed allocation) must fail these tests.
All 1,768 target body single-bit changes, truncated/extended extents, and an
independent mutation of each of eight resolved call edges must fail checks.
These negative controls validate the checker and the model, not whole-target
behavior. Expected mutant failures remain in raw logs.

`isolated-replays.json` records two successful replays under different absolute
roots inside this packet, each containing only model.rs, replay.py, focused.json
and a read-only-use hardlink of the necessary target. No historical Git object
or shared source dependency is needed. Full comparison records were identical.

## Verification and limits

Change types: non-ui.
Test results: `make doctor` passed, analysis ready and exact rebuild not ready.
`make reproduce` passed (`reproduce.log`). Packet replay, two isolated replays,
manifest check and `git diff --check` pass. `make verify` is blocked by a
pre-existing packet digest mismatch for `../../../src/node115-base/src/l1_map.rs`.
Shared evidence is left untouched. The unsharded full test suite was not run,
as assigned; focused Rust and corruption tests are retained in `replay.log`.
Proof of change: complete new Rust caller candidate with replayable full extent
comparison and checked return/unwind ownership boundaries.
Runtime logs: `replay.log` contains only source-built synthetic tests and static
analysis; `reproduce.log` contains repository inventory checks.

Next question: recover the actual element/payload types and helper compilation
boundary, then reproduce target TLS relaxation and allocator binding without
hiding the retained 222-vs-221-byte mismatch. Full helper closure, actual runtime
behavior, LSDA equivalence, and whole-node equivalence remain open.

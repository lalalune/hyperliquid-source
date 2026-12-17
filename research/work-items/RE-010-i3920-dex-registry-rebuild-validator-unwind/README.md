# RE-010 #3920: validator-disable exception ownership

Component: dex-registry. Sole target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `7dfaa46d0402c5a6bd3d2ae1e29447ee24c78c67`. Independent MIT
checks; no captured execution or emulation. No acceptance-gate change.

## Bounded question and overlap

The preceding validator-state packet recovers the operation and the range
packet compares compiler bodies. Both explicitly leave native unwind cleanup
open. The earlier quantity dispatcher packet excludes landing-pad behavior.
This increment establishes the exception-table edges and owned-buffer releases
for that same validator arm, and tests cleanup in the existing Rust operation.
It does not repeat arithmetic recovery or claim the whole dispatcher.

Before work, origin/main was fetched and its tree, dex-registry implementation,
relevant packets, catalogue/seed records and history were screened. The two
previous worker commits were retained unchanged. Existing work establishes the
ordinary paths; no prior selected-arm LSDA/cleanup proof was found.

## Original observations

All addresses below are ELF virtual addresses. `observations.json` retains
file offsets, FDE/CIE addresses, whole-function fingerprints, complete call-site
tables, compact selected code windows and actual relocation bindings. The
replay authenticates the entire ELF and freshly parses FDEs and both LSDAs.

- Collector FDE: `0x22b3160..0x22b3298`, LSDA `0x208f88` (20 bytes).
  Its three call-site records are exhaustive. Only
  `0x22b3247..0x22b3263` routes to `0x22b3276`, with action **zero**
  (cleanup). This contains multiplication/addition panic calls at
  `0x22b324e` and `0x22b325d`. Allocation and allocation-error calls have
  no local landing pad; they cannot be attributed this cleanup edge.
- Collector landing pad `0x22b3276..0x22b3298` saves the exception pointer,
  tests capacity in RBX, and, if nonzero, calls release with
  `(R14, RBX * 8, 0)`. It then resumes unwinding. Release uses **capacity**,
  not the initialized prefix length. There is no element destructor loop.
- Caller FDE: `0x2913750..0x2914169`, LSDA `0x242b44` (95-byte header
  and call-site table). All 15 rows are preserved, but other dispatcher arms
  and their action/type tables remain excluded. Lookup `0x2913af0` and
  collector call `0x2913ee4` route to `0x2914095`, action zero. That landing
  pad saves the action-name capacity from R15 and joins name cleanup.
- The halt call `0x2913f35` is covered by `0x2913f32..0x2913f3a` and routes
  to `0x2914124`, action zero. It first releases the collected buffer using
  `(RBP, [RSP+8] * 8, 0)` when its capacity is nonzero, then joins name
  cleanup at `0x2914143`.
- Action-name pointer/capacity are read from action+0x10/+0x08 into R12/R15
  at `0x2913ad6..0x2913ade`. The common cleanup releases
  `(R12, [RSP], 0)` if name capacity is nonzero. Thus the caller does not
  release an uninitialized vector when collection itself unwinds; after
  collection succeeds, a halt unwind releases vector then name.
- All three selected release calls (`0x22b328a`, `0x291413d`, `0x291415b`)
  use GOT `0x64df4a0`, whose R_X86_64_RELATIVE addend is `0x635de30`.
  Resume calls resolve through PLT `0x63f0a50` and its actual
  R_X86_64_JUMP_SLOT symbol **`_Unwind_Resume`**. The shared allocator and
  platform unwinder implementations remain external dependencies.

The installed byte at row+0x468 is written before collection. Neither selected
cleanup route writes that row or invokes halt. Consequently these cleanup
routes do not roll back the state byte or previous halt effects. This does not
assert that the opaque halt implementation cannot itself change registry state.

## Rust validation and controls

`src/dex-registry/tests/validator_unwind_115.rs` reuses the existing registry
fixtures and adds a thread-local allocation observer around the real
`apply_validator_disabled` method. The observer delegates allocation to System;
it records the first allocation of the expected vector size and checks release
of that same pointer with the original size. Tests run with one test thread.
It is test instrumentation, not a reconstruction of the native allocator.

The three new tests cover panic on each of the three halt positions, exact
callback prefixes, retained state/m/reserve fields, multiplication overflow
before any element write, addition overflow after a valid prefix, ordinary
success, empty disable and enable without a vector allocation. Both debug and
release run **six tests** (three existing fixture tests plus three new tests).
Arithmetic failure reaches no halt callback. Full-capacity buffers are released
once despite partial collection or partial consumption.

A scratch-only mutant changes the production operation to keep its vector in
ManuallyDrop and iterate borrowed elements. Its halt-unwind test fails with
allocation/free counts `(1, 0)` instead of `(1, 1)`. This is a behavior control,
not just a hash mutation. Static controls change each of the 115 retained LSDA
bytes and reject every truncated prefix; they require changed call-site/type metadata
or decoding rejection. Selected route, boundary, instruction and relocation
assertions independently bind the ownership interpretation to the target.

The Rust API borrows the name. It does **not** reproduce the target's owned
action-name allocation or its release. That ownership must be supplied at an
admitted-action integration boundary. No fake name release was added.

## Reproduce

From repository root, offline, with Python 3, Capstone, pyelftools, and pinned
rustc 1.95.0. All compiler invocations use at most two jobs. The replay builds
only independently authored Rust and writes scratch products beneath `work/`;
with no arguments it never writes tracked files.

```sh
make doctor verify > work/worker38-doctor-verify.log 2>&1
make reproduce > work/worker38-unwind/reproduce.log 2>&1
python3 -B research/work-items/RE-010-i3920-dex-registry-rebuild-validator-unwind/replay.py
CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path src/dex-registry/Cargo.toml --target-dir work/worker38-unwind/target
```

`offline.log` retains replay output and the test-source hash; `checks.log`
records tool versions and repository/focused checks. `MANIFEST.sha256`
authenticates this packet. Full-suite/catalogue staging belongs to the
coordinator, as assigned.

## Remaining gaps

This closes the selected static unwind routes and verifies Rust vector lifetime
on host panics. It does not close native allocator internals, allocation abort
semantics, panic payloads/personality implementation, other dispatcher arms,
owned action ingress, authorization, halt effects, persistence or integration.
Complete compiler-body identity remains unmatched in the preceding packet;
no byte matching or whole-component coverage credit is claimed here.

Exploratory scratch compiler variants removed the extra allocation-marker call
with fat LTO but still failed complete-body equality (the public-input candidate
was 314 bytes versus 312). They supplied no identity result and were not
promoted into production. Next: recover the admitted-action ownership boundary
before integrating an owned action and its cleanup with the existing borrowed
registry operation.

# RE-008 / #3926: enclosing task/channel drop at 0x5a5ba50

Component: consensus, worker consensus-high. Target: Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline: `26e32b03f3`. All addresses below are ELF virtual addresses.
This is a **negative reconstruction result**, not a matched window. No registry,
progress gate, generated catalogue, or lower-partition implementation is changed.

## Bounded question and observations

Does the existing task receiver / Links / task sender model reproduce the
unregistered enclosing drop FDE `0x5a5ba50..0x5a5bacb` (123 bytes)?

`records.json` rechecks the target digest and actual .eh_frame extent. The direct
calls at `0x5a35dbe`, `0x5a35f1c` belong to `0x5a35480..0x5a35f48`; the call at
`0x5a79306` belongs to `0x5a79040..0x5a79378`. Caller scans are byte-pattern leads;
the instruction boundaries are confirmed by the target disassembly for this
selected function, not by treating every E8/E9 in .text as an instruction.
The existing owned-inventory labels this FDE a lead, not proven first-party
ownership. No stronger ownership claim is made here.

`target.asm` shows releases in order at offsets 0, 8, 0x20, and 0x70:

- Direct receiver-like drop at `0x5a3b0b0`.
- Arc strong-count decrement; zero calls through GOT `0x64e6eb0`.
- Direct Links-like drop at `0x5a3aaf0`.
- Tail call to counted-sender-like drop at `0x5a56e20`.

The unwind paths release the remaining fields, resume through `0x63f0a50`, and
have one panic-in-cleanup call. All target operands and rebuilt operands are
retained separately in `records.json`; none is transplanted into compiled code.

## Model, experiment, and counterexample

The MIT Rust candidate reuses the repository-authored `messages.rs` from
RE-008-node115-consensus-identity-batch-18 through an explicit upstream module.
That packet identifies `0x5a3b0b0` as a task receiver by role, **without matching
its body**. The field type and enclosing Rust type identity remain inferences.
`TaskLinks` has a task receiver, Arc<AtomicU64>, Links and counted task sender;
non-dropping fields occupy the observed gaps. Their meaning is unknown.

Two separate clean Cargo targets and empty Cargo homes compile the candidate
with rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, ThinLTO,
codegen-units 1, overflow checks and real tikv-jemallocator 0.6.0. All eight
resolved packages are path dependencies; no registry lock entries or downloads.
The linker retains relocations with `--emit-relocs`.

Both complete rebuilt ELF files have SHA-256
`02cfe7740a3b3f29e94064f0ea99ea649594aa7f52d5b7daf5aa32237b95f687`;
they emit the same 128-byte body and relocation records. The complete
candidate is five bytes longer than #115. `candidate.asm` has three cleanup
entry blocks, versus two in the target: an additional `mov rax,r14; jmp rel8`
entry. The normal-path field offsets agree, but this does not establish unwind
semantics or callee equivalence. The comparator refuses credit for unequal
extents and also refuses credit for equal structures without callee closure.
It neither trims the candidate nor masks the extra instructions.

## Reproduce

From the repository root:

```sh
python3 -B research/work-items/RE-008-node115-consensus-high-task-links-drop/verify.py --build
python3 -B -m unittest tests.test_consensus_high_task_links_drop_115
```

`--build` uses Python temporary directories for empty CARGO_HOME and separate
`work/consensus-high-task-links/repro-a` and `repro-b` targets. The recorded
source and dependency hashes pin the comparison. The native binaries are
compiled and read only; neither captured node nor captured visor is executed.
`rust-tests.log` records a release-mode offline/locked Cargo test with another
empty CARGO_HOME. The test checks offsets against the observed target accesses.
Python controls reject mutations and truncated synthetic comparison inputs;
they also verify the target digest and replay the recorded extent failure.

## Evidence and remaining work

Change types: non-ui.
Test results: offline.log, rust-tests.log, checks.log, reproduce.log.
Proof of change: independent compiled counterexample, decoded operands,
actual FDE boundaries and raw disassemblies retained in this packet.
Runtime logs: offline compilation and static inspection only, plus the
project-authored Rust layout unit test; no captured execution.

No new matched bytes, no relocation qualification, no full unwind/LSDA or
callee equivalence, no whole-component denominator, and no gate change.
## Exception-table localization

`unwind.py` decodes both actual FDEs and LSDAs with the repository's existing
`tools/unwind_compare_115.py`. Their normalized CFA programs agree. The
compiled LSDA has call-site `(26, 6, 60, 0)` for the Arc slow-drop call; the
#115 LSDA has no call-site row covering offset 26. The compiled cleanup pad
at offset 60 releases the remaining Links and sender. The target's corresponding
normal-path Arc call has no such cleanup entry. This identifies the specific
call-site contract behind the five-byte discrepancy without changing any bytes.

The target call resolves through GOT `0x64e6eb0` and a dynamic RELATIVE relocation
to `0x5a8c0f0`. Both rebuilt and target slow-drop FDEs are 30 bytes; all 26 bytes
outside the four-byte deallocator operand agree. `unwind.json` retains both
operands and their resolved destinations. This observation does not establish
Rust type identity, allocator equivalence or compiler IR unwind attributes.
The receiver and Links helper bodies remain unqualified.

The codegen controls in `variants.json` keep the source model unchanged:
opt-level 2 still emits 128 bytes, while codegen-units 16 emits 175 bytes.
Neither matches #115's 123-byte FDE. These two controls do not exhaust compiler
or crate-placement possibilities. `allocator_placement.py` also moves the global allocator into the upstream
model crate, using generated control sources under ignored work/. It still
emits 128 bytes and the extra Arc cleanup row (`allocator-placement.json`).
This rules out that single placement change under the tested profile. The next
question is which additional crate boundary or source-level contract lets #115
omit that cleanup; neither a field-layout change nor an unwind attribute is
established by these results.

Replay the exception tables after building with:

```sh
python3 -B research/work-items/RE-008-node115-consensus-high-task-links-drop/unwind.py
python3 -B research/work-items/RE-008-node115-consensus-high-task-links-drop/variants.py
python3 -B research/work-items/RE-008-node115-consensus-high-task-links-drop/allocator_placement.py
```

The six Python tests include actual LSDA decode expectations, truncation and
encoding rejection, and an observable landing-pad mutation. Synthetic comparison
controls additionally verify that no structural match alone earns credit.

Validation history: the interrupted run's `make test` ended during module 8
of 3,398 (exit 130), and its `make catalogue-check` reported stale generated
components. Those original logs are retained. The resumed validation results
are recorded separately in `resumed-checks.log`; no full-suite pass is inferred
from focused tests. No registry or progress changes are part of this packet.

# RE-012 #3927: nested send cancellation and buffer sentinel predicates

Component: node-runtime. Target: Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base: 43824a1ac56deeff2756c6f8b1ad7f61cef483ba.
Independent MIT implementation: src/node115-peer-queue/cancel_send.rs,
exported by the existing crate. No imported source, prior packet, registry,
generated file or gate was changed.

## Bounded question and overlap

The preceding cancellation dispatcher leaves its Send effect opaque. This
increment recovers that effect at 0x2ca5820, including its local exceptional
control flow. Prior greeting-arbitration and receive-cancel packets record the
call but do not implement this helper. The byte-window and seed catalogues have
no entry for this start; the seed catalogue explicitly contains no inferred
reference-address seeds. research/components.json assigns this existing crate
to node-runtime.

The authorized fetch succeeded, resolving origin/main to
a3b36188d87ce1d2586de20425b261b58850664f. Inspection with git diff, git log and
git grep found no new implementation of this helper or changes to the owned
crate beyond absence of the prior cancellation increment awaiting integration.
The checkout remains on its original branch; no merge, rebase or push.

## Original observations

Coordinates are ELF virtual addresses. The FDE is
[0x2ca5820,0x2ca5958), 312 bytes; the code file offset is VA minus 0x1000.
instructions.txt retains the complete bounded body with original bytes.
results.json preserves the FDE/LSDA records, hashes, relocated GOT targets,
helper FDE identities and the caller instruction bytes. This is complete local
static decoding, not a whole-node call-graph claim.

* The caller at 0x2ca4156 passes parent+0x1b0 in RDI, then calls this helper
  at 0x2ca415d. Thus helper byte +0x310 is parent byte +0x4c0, distinct from
  the outer dispatcher's suspension byte at parent+0x4d8.
* Bytes +0x310 and +0x309 must both equal 3. Otherwise it returns without
  touching reference storage, flags or allocations.
* If bytes +0x300 and +0x2fa both equal 3, the pointer stored at +0x170
  identifies a reference counter. LOCK DEC decrements that counter. Only the
  transition to zero dispatches a final release, passing the address of the
  pointer field in RDI. Byte +0x168 == 0 chooses GOT 0x64dfdb8 -> 0x5ce86d0;
  any nonzero value chooses GOT 0x64dfdc8 -> 0x5ce8da0.
* Timer cleanup at 0x2ca0790 receives object+0x178 even when final release
  unwinds. Successful timer return, or a first timer unwind, clears byte
  +0x2f9. A second unwind during timer cleanup calls termination at
  0x1680cab and does not clear the byte or release the buffers.
* After that nested cleanup (or when its inner predicates are inactive), capacity
  +0x80 and pointer +0x88 select the first deallocation. Nonzero capacity
  calls relocated 0x635de30 with (pointer, capacity, 0) in RDI/RSI/RDX.
* The second capacity/pointer are +0x68/+0x70. On normal return, NEG/JO/JAE
  excludes exactly zero and 0x8000000000000000; all other raw bit patterns
  release. On unwind, TEST/JG or TEST/JLE instead releases only positive signed
  capacities. These predicates agree on ordinary nonnegative capacities and
  the sentinel, but differ for other negative raw patterns.
* LSDA maps final-release unwinds to 0x2ca58ed and timer unwinds to
  0x2ca5904. The former invokes timer cleanup with a nested landing pad at
  0x2ca58fe. Remaining cleanup resumes the original token through the
  _Unwind_Resume PLT entry at 0x63f0a50. Deallocation has no cleanup edge here.

Timer, driver and buffer names are inference from the previously established
caller relationships. Exact original Rust types, allocator identity and valid
capacity domain are not recovered. A raw high-bit capacity is a predicate
control, not evidence that a live valid object can contain it.

## Independent implementation and checks

State::cancel preserves the four gates, sequential reference-counter arithmetic,
both driver variants, cleanup order, ownership byte and both raw capacity
predicates. Effect callbacks supply opaque helpers. Err(u64) represents a
synthetic unwind token; Failure::Abort records termination without aborting
the test process. Deallocation is explicitly required to be non-unwinding.

check.py authenticates the full target digest, FDE extent and actual caller,
decodes the body with Capstone 5.0.7, and interprets its instruction and LSDA
control flow using byte-addressed memory. All helper arguments are checked:
field address for final release, timer offset, and pointer/capacity/zero for
both allocations. Helpers remain stubs; callee identities and hashes are not
claims of callee equivalence. Saved registers/stack slots are abstracted because
their values are not observed after return; no native unwind ABI is exercised.

The checker compiles the actual Rust module through probe.rs at opt-level 0
and 3 using rustc 1.95.0 (59807616e 2026-04-14). Both runs agree with all 57,728
static-interpreter cases. Inputs include every byte value independently in all
five discriminant fields, active/inactive nested combinations, reference
counts 0/1/2/u64::MAX, seven capacity boundaries per allocation, normal return,
every single helper unwind and both final-release/timer double unwinds.
Comparison includes the full effect order, counter, ownership flag and original
unwind/termination outcome.

Nine instruction mutations and one LSDA mutation produce distinguishing
witnesses retained in results.json. The branch mutations specifically distinguish
normal sentinel exclusion and the unwind signed-positive check. Negative controls
deliberately bypass target authentication only within their local instruction
maps; the original artifact is never edited or executed.

This is a tested Rust effect recovery, not a compiler-byte comparison. No masks,
matched-byte count, native layout implementation or identity claim is made.
The existing Cargo.lock and real path dependencies remain unchanged.

## Reproduce

From the repository root in the authorized Linux checkout, offline:

    make doctor verify > work/re012-followup-doctor-verify.log 2>&1
    python3 research/work-items/RE-012-i3927-node-runtime-rebuild-send-cancel/check.py
    CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path src/node115-peer-queue/Cargo.toml
    rustfmt --edition 2021 --check src/node115-peer-queue/cancel_send.rs research/work-items/RE-012-i3927-node-runtime-rebuild-send-cancel/probe.rs
    git diff --check

The checker uses Python 3.12.3 and existing repository static-ELF helpers.
It writes only transient probe executables and output under
work/re012-worker12/send-cancel/ and checks against the retained output.
Only independently authored Rust executes. Commands run through the supplied
controller; no captured execution, networking beyond the authorized Git fetch,
external services or parallel builds are used. Manifest paths are packet-relative and can be checked by running
sha256sum -c MANIFEST.sha256 from this packet directory.

## Results and remaining gaps

make doctor verify passed, including authentic inputs, 39 imported files and
9,655 pre-existing packet manifests. Doctor still reports exact_rebuild_ready
false; that is retained rather than interpreted as reconstruction completion.
The crate's 33 tests passed. The focused checker covers all 80 instructions and 26 conditional edges in
the selected body; output digests are in results.json.
Full suite/catalogue checks remain assigned to the coordinator. No inventory
or literal interpretation changed, so make reproduce was not applicable.

Native concurrent atomic behavior, allocator and timer internals, runtime
resource ownership, Rust unwind ABI and compiler-produced byte identity remain
open. The next substantive question is native-ABI composition of this send
cleanup with the parent dispatcher and typed owned send state. No gate changes
or whole-component completion credit are requested.

# RE-006 #3915: complete native TWAP drain candidate

Component orderbook. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust; Rust standard-library code retains its upstream license.
Reference revision and focused component/seed/inventory records: `inputs.json`.

## New result

A complete, separately compilable Rust candidate for
**`0x5a15290..0x5a1571d`** now includes both levels of ring/tree membership,
heap removal, batch ownership and collector handoff. Two fresh compiler builds
produce identical bodies and relocation records. The candidate is **1,106 bytes**
versus **1,165 native bytes**: extent mismatch, no full-function identity and no
new matched-byte credit. The complete unplaced bodies, ten root relocation
records, original call census and exact helper comparisons are in `records.json`.
No shared source, registry, generated file or gate changed.

The earlier `twap-advance-source/due-batch` packet already recovered the logical
batch semantics and compared four native twins; it expressly lacked a compiled
Rust comparison. This packet adds the complete native-layout compiler candidate,
actual source helper bindings and boundary-tested collector handoff. It does
not claim those earlier semantics, heap recovery or dependency bytes as new.
The registry and all its shards were inspected: this drain was unregistered.
The owning iterator, materializer and priority-removal helpers considered first
were already registered and were rejected as targets. Existing registered source
files remain untouched; all implementation dependencies here are installed std.

## Evidence and interpretation

Addresses are linked ELF VAs; ends are exclusive. Replay authenticates the whole
artifact and parses real `.eh_frame` FDEs with pyelftools. It completely decodes
the root and validates internal direct-branch destinations. It retains FDE and
CIE offsets, body hashes, seven direct calls and three indirect slot bindings.
The known matcher edge at `0x54bb9c3` reaches sibling drain `0x5a15720`, whose
collector edge at `0x5a15b6d` reaches `0x5b2fd20`. The selected root calls its
collector `0x5b315b0` at `0x5a156dd`. These are focused edges, not all-xref coverage.

The independently authored candidate uses a 40-byte heap entry with unsigned
ID at +0, signed nonzero date at +8, unsigned seconds/nanos at +12/+16 and user
at +20; the enclosing tracker has heap at +0 and the user map at +24. User
ring rows are 56 bytes and nested order bodies 104 bytes aligned to eight.
Output key rows have user at +0 and ID at +24, stride 32. Layout tests enforce
these compiler-dependent choices. Private source names and precise original
order type are inferred; the opaque order body is never read by this function.

Missing users and missing orders take separate pop paths before the queued-time
test. Live roots compare signed date, then unsigned seconds and nanos, and
include equality. No stored order deadline is read. A live future root stops
selection; duplicates remain duplicates. Only after the selection loop does the
function transfer the owning key iterator and six context references/pointers
to the collector. This interpretation is prior evidence, now implemented in a
native-layout candidate rather than a logical map-only model.

## Compiler comparison and call closure

Build uses rustc 1.95.0, edition 2021, opt-level=3, overflow-checks=yes,
codegen-units=16, embedded bitcode, rlib output; `ar` extracts unmodified compiler
objects. No linker, assembly, transplanted code or captured execution. Builds
run sequentially. `records.json` retains actual symbol names, section-symbol
resolution, relocation types/addends and complete source bytes.

* Three source pop references reach the fresh 1,060-byte std specialization.
  Its 1,052 non-relocation bytes equal the native pop at `0x4ecae60`.
  Both GOTPCREL fields have addend -4 and resolve to the native `memcmp` slot
  `0x64dfb50`, whose dynamic relocation names `memcmp`. This is reproduction
  of a previously recovered dependency, not new credit or libc equivalence.
* Both source ring-search calls bind directly through PLT32 relocations to
  their freshly compiled leaves. The 283-byte ID search is raw-equal to
  `0x57f36b0`; the 455-byte user search has 435 equal non-relocation bytes and
  five verified `memcmp` operand equations for `0x57f4ac0`. An initial candidate
  had two five-byte forwarding wrappers. Inlining that authored adapter removes
  both wrappers and preserves the complete 1,106-byte root extent and tests.
* The source root's remaining roles are the inlined user-tree `memcmp`, grow,
  collector, `sdallocx` cleanup and `_Unwind_Resume`. Target slot bindings are
  preserved. Grow implementation, allocator implementation, collector ABI and
  behavior, unwind/personality/LSDA identity and inlined-tree full equivalence
  are unclosed. Source collector dispatch is GOT-indirect; native is direct.

There is no aligned comparison metric for unequal root extents, and no root
operand normalization. Helper operand equations use actual object relocations;
no patched executable or synthetic byte image is produced. Even equal helper
bodies do not prove the enclosing transition, vtables/data or whole ELF.

## Checks and replay

From repository root, offline, with no required arguments:

```sh
python3 research/work-items/RE-006-i3915-orderbook-rebuild-drain-native/replay.py
```

Requires installed rustc 1.95.0, Python, Capstone, pyelftools and binutils.
Replay compares freshly generated records to the retained records, then checks
all packet hashes. `--capture` is authoring-only. Temporary output stays in
ignored `work/w22-drain-native`; no network or captured binary execution occurs.
`checks.log` records the original replay output. `verification.txt` records
repository checks and two isolated absolute-root replays. No historical Git
object, mutable registry hash, machine-specific Cargo path or external source
file is required for replay.

Each debug/release test run executes three tests including **2,016 fixtures**:
both map representations independently, ring heads 0/1/7/31, user counts
0/1/2/11/12/32/65, negative/minimum/maximum signed dates, unsigned time maxima,
zero/high-bit/MAX IDs, repeated keys, missing users/orders, equal deadlines,
future stale heads and live future stopping. A layout test requires a genuinely
wrapped ring. The oracle sorts an independent flat list and compares membership
pairs without calling the candidate map/heap operations. These are raw ordering
fixtures, not a claim all extreme date/time combinations are canonical dates.

A collector fixture checks one call after the full drain, preserves duplicates,
requeues at exactly now and confirms those requeues are outside the current
batch. Injected collector unwind leaves those callback updates in place. Only
Rust test code executes; the comparison allocator is never linked or run.
The collector result uses a representative drop-free 160-byte row and is not a
recovery of its payload or native drop contract. Valid sorted unique maps,
nonaliasing storage and normal helper contracts are preconditions; corrupt
native pointers/headers are not executable fixtures.

Fourteen native instruction/call mutations are rejected with digest bypassed
inside the control. All 1,060 one-bit-per-byte pop mutations plus a relocation
kind change are rejected. Six independently compiled semantic mutants fail the
unchanged tests: exclusive deadline, inverted membership, reversed time test,
wrong ID, reversed batch and discarded future tail. Compilation failure or a
crash is not accepted as a successful semantic rejection.

## Remaining work

No acceptance gate requested. This is a full-body candidate with a retained
negative identity result, not a completed TWAP matcher. Next resolve root stack/CFG
layout differences, then reconstruct the owning collector payload and prove
its allocator/unwind edges. The complete matcher and end-to-end state transition
remain open.

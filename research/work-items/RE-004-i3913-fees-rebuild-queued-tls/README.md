# RE-004 #3913: queued fee-scan TLS accessor

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component allocation: fees; this is a **shared dependency TLS accessor**, not
exclusive first-party fee arithmetic. Base: `a25a8fe02294cf506a77d322e24c18a55849dc68`.
Coordinator snapshot inspected: `2e068446739e6ef1ffb577b2d4774b5cbfa41ed2`.
Only this new packet is changed. No milestone or coverage gate is requested.

## New result

Independent MIT Rust recovers the complete normal-return contract of
**ELF VA `0x3ced370..0x3ced3ac`**, reached by the maximal-range fee scan's queued
path. The existing maximal-dispatch packet stops at the callback binding.
The split/TLS packet records the same callback address without recovering this
accessor. The coordinator also has a published-crate template for this address
with 45/60 raw-equal bytes and three unresolved relocation records; that is
retained as `prior_template_comparison`. This packet adds independent source,
actual linker resolution, concrete helper/TLS bindings and full transfer checks,
not another claim to discover the template. The initializer `0x3f10fb0` already has a raw-equal dependency record;
its recovery is expressly not repeated or counted here. The precise record,
fees component allocation, seed record and coordinator overlap search result
are retained in `focused.json`; no whole registry or crate is pinned.

The new proof compares both complete instruction streams (15 target and 15
candidate instructions), including the initialized fast path, initializer
argument forwarding, helper-return independence, and saved register/stack
restoration. It covers all 256 initialized-byte values, three thread-pointer
bases, null/non-null incoming pointers, and two distinct helper return values:
**3,072 static transfer cases**. Eighteen corruption controls must fail (16 transfer/extent/relocation controls and two actual negative links).

## Observations and ownership

`observations.txt` is the complete 60-byte target body. The original FDE/CIE
records establish its extent and are revalidated against the authenticated
ELF; these focused records were selected from the prior maximal-dispatch
packet, not inferred from function ordering. Original virtual addresses are
used throughout. Static analysis is complete for this body, not its callers.

- Target `0x3b91872` materializes callback table `0x6474550` for the queued
  dispatch; `0x3f13ac4` clears EDI and calls `[rsi]`.
- The table's R_X86_64_RELATIVE addend is `0x3ced370`. Thus the queued path
  enters this accessor with a null incoming argument. Non-null inputs are
  additionally checked because the accessor accepts and forwards RDI.
- The accessor computes `slot = thread_pointer - 0x498`. It tests the byte
  at `slot+12`. Any nonzero value returns `slot` immediately.
- Zero calls `0x3f10fb0(slot, incoming)` and returns the original `slot`,
  irrespective of the helper's return register. The call's rel32 destination
  is checked by decoding the actual target instruction, not by a name.
- The wrapper writes no non-stack memory. Initialization side effects belong
  to the opaque helper. Neither the TLS allocation nor initializer internals
  are new equivalence claims here.

`Slot` deliberately keeps its first 12 bytes and trailing three bytes opaque
with `MaybeUninit`; only its initialized byte is read. Valid aligned TLS
storage and stable thread pointer are assumed. Shared-dependency provenance
and original Rust type/name remain inferred; fee allocation follows the
concrete queued scan edge, not binary adjacency or a source-path guess.

## Compiler comparison and controls

`access.rs` has no external package dependencies and does not modify any pinned
registered source. It builds directly with rustc 1.95.0, `opt-level=3`,
`panic=abort`, `relocation-model=static`, and `-Z tls-model=initial-exec`.
`RUSTC_BOOTSTRAP=1` enables the external thread-local declaration and TLS model;
these are explicit build assumptions, not recovered build provenance. The
initializer declaration has a `#[cold]` code-generation hint; this is likewise
an explicit build choice, not an assertion about the original source.
Two sequential builds produce identical complete bodies and relocations.

**60/60 linked wrapper bytes are raw equal, with no masks.** The linker output
is produced entirely from the independent Rust object and `tls_fixture.rs`,
using `place.ld` and `ld --defsym initialize=0x3f10fb0`. GNU ld performs the
two GOTTPOFF initial-exec-to-local-exec relaxations and resolves the direct
PLT32 helper call. No byte patching, copying target instructions or synthetic
byte transplantation occurs. Two complete compile/link runs agree. The linked
ELF is never executed and is only a wrapper comparison artifact.

`comparison.json` retains unlinked and linked bytes/hashes, all three original
relocations, PT_TLS metadata, linker/compiler versions and actual comparison.
`compiler.txt` is the unmodified object body; `linked.txt` is the linked body.
The two TLS relocations bind `QUEUED_TLS-4` to the observed offset `-0x498`.
The call relocation binds `initialize-4` to the observed `0x3f10fb0` edge.
The 0x498-byte TLS fixture places the slot first in a link-only TLS extent;
it reproduces the observed offset but **does not recover the global TLS layout**.
The absolute helper symbol is a declared external boundary, not its body.

The initial candidate without the cold hint was 48 bytes versus 60 target
bytes. Its raw output and complete original comparison remain in
`unannotated.json` and `unannotated.txt`; replay re-creates its source by
removing only the hint and reproduces that negative result. It is not discarded
or credited as byte identity. Negative links with TLS extent 0x49c or helper
address 0x3f10fb1 both produce unequal full bodies. These checks distinguish
real linker binding from merely ignoring relocation bytes.

`transfer.py` accepts only the decoded instruction/memory domain used here.
Every instruction must be visited across cases; unknown instructions, reads,
helper targets or unbalanced stack/register effects fail closed. Helpers are
normal-return summaries that clobber caller-saved registers. There is no
native execution of either target bytes or the compiler object.

Controls alter TLS/flag offsets, flag value and branch direction, call reach,
incoming/helper pointers, return-pointer save/restore, callee-saved restore,
helper destination, whole-function extent, and all three relocation addends.
`comparison.json` separates unequal summaries from rejection outside the
supported transfer domain. This is conditional static validation, not runtime
differential testing, unwinding proof, or a proof over every machine state.

## Reproduce

From repository root, with installed rustc 1.95.0, Python, Capstone and
pyelftools; no downloads or target execution:

```sh
python3 research/work-items/RE-004-i3913-fees-rebuild-queued-tls/replay.py
(cd research/work-items/RE-004-i3913-fees-rebuild-queued-tls && sha256sum -c MANIFEST.sha256)
make doctor verify > work/w28-fees/doctor-verify.log 2>&1
make reproduce > work/w28-fees/reproduce.log 2>&1
git diff --check
```

Replay needs no arguments, authenticates the whole artifact, focused original
records, compiler results, archived comparisons and packet manifest, and
writes only transient output under the invoking directory's `work/`.
For an isolated packet, `NODE115_ELF` may point to the same authenticated ELF.
No repository Python modules, other packets or historical Git objects are
required for replay. `capture.py` documents the initial extraction using
available repository evidence; it is not a replay dependency.
Two isolated copies at different absolute roots were replayed with only this
packet and that read-only ELF input. Exact outcomes are in `verification.txt`.
Full-suite/catalogue integration remains with the coordinator.

## Remaining gaps

This closes only the accessor contract on the queued fee-scan path. Initializer
body equivalence is pre-existing evidence; its behavioral contract, TLS layout,
helper aliasing/lifetimes, scheduling, unwinding, cancellation, other callers,
fee-schedule correctness and whole-node identity remain outside this proof.
Next recover the queued helper's use of this initialized slot and its lifetime
across job submission. Raw identity is limited to the complete 60-byte wrapper under the explicit
TLS extent, helper binding and placement assumptions above; it does not
establish whole-component, helper-body or whole-ELF identity.

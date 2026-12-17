# RE-004 #3913: complete fee-solvency bridge call-state proof

Component: fees. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference base: `b3b10d332` (fetched main). Partial static result;
no gate change, full-function byte identity or scheduler behavior claim.

## Missing proof resolved

The prior `RE-004-i3913-fees-rebuild-traversal-abi` packet left the outer
solvency bridge as an unexplained 180-versus-188-byte compiler mismatch.
This packet proves its complete **call-state and normal-return correspondence**
using a closed, straight-line symbolic transfer checker over both full bodies.
The checker handles all 35 target instructions and all 34 compiler instructions,
rejects unsupported instructions, and treats the single external call as an
explicit opaque SysV normal-return summary. It does not run either executable,
provide concrete input fixtures, evaluate floating-point operations, or claim
the external call terminates or computes the correct result.

The newly rebuilt MIT Rust candidate uses the observed field layout, two scale
copies, stack-local scratch and bound, and a declared external driver. The
16-byte alignment is a candidate layout choice supported by the aligned stores;
it is not a recovered source type declaration. Candidate source is adapted
from the prior independently authored MIT bridge; that source is credited,
not claimed as newly discovered. Initial opt-level 1/2/3 candidates all retained
180-byte extents; size-focused exploratory builds also failed to match. The
final checker pins opt-level 3 and preserves the actual mismatch.

Overlap checks covered latest main, prior worker branches, fee component paths,
byte-window shards, the fee-point-classifier packet and the empty seed catalogue.
No existing packet supplies this complete bridge transfer proof. The prior
126-byte driver proof is replayed as a dependency and receives no new coverage
credit. No previous evidence, shared registries or implementation crates change.

## Evidence

All addresses are ELF virtual addresses. The actual FDE/CIE records authenticate
`0x457cbf0..0x457ccac` (188 bytes). It has one straight-line basic block with
one call and a return; complete instructions are in `observations.txt`.
The fee-solvency caller at `0x36a5cb2` directly calls this body. Its call at
`0x457cc9b` reaches the previously compiled 126-byte driver at `0x3ddba40`.
The replay first rebuilds the prior driver, then finds its complete bound body
uniquely in target `.text`, **before reading the bridge's call operand**.
This independently selects the bridge's single call destination; it does not
infer a helper name from the owner's observed displacement.

The observed contract at that call is:

| Item | Exact value / bytes |
| --- | --- |
| RDI | Original output pointer |
| RSI | Stack-local traversal, 16-byte aligned |
| RDX | Separate stack-local six-element scale array |
| RCX | 6 |
| Traversal +0 / +8 / +16 | Count 6 / separate scales pointer / original input pointer |
| Traversal +24 / +32 | Uninitialized one-byte scratch pointer / bound pointer |
| Traversal +40 / +48 / +56 | 0 / `usize::MAX` / direction byte 0 |
| Traversal +57..+64 | Seven uninitialized padding bytes |
| Traversal +64..+112 | Exact 48 input bytes from input +48..+96 |
| Separate scale array | A second exact copy of those same 48 input bytes |
| Bound cell | `usize::MAX` |
| Normal return | Original output pointer; original stack and callee-saved registers |

The two scale arrays are distinct; neither aliases the bound or scratch.
Both copies retain all bit patterns, including infinities, NaN payloads and
signed zero, because the checker propagates opaque byte identities. Input
capture fields are passed by pointer and never read by this body. The scratch
byte and padding are deliberately not invented as initialized zeros.

## Implementation and comparison

`bridge.rs` is a no_std standalone compiler candidate with no dependencies or
new Cargo crate. Two sequential rustc 1.95.0 builds agree on function bytes and
actual ELF relocations. The one `R_X86_64_PLT32` relocation is applied using
`S + A - P`, with addend -4, and reversal restores the compiler bytes exactly.
No target instruction bytes, padding, masks or synthetic instructions are added.
`compiler.txt` retains the complete relocation-bound candidate disassembly;
`comparison.json` retains body hashes, lengths, relocation, FDEs and tool versions.

**Raw full-body result: extent mismatch, 180 versus 188 bytes.** There is no
aligned-byte denominator, normalized-match claim or byte-coverage increment.
The target computes the separate scales address twice; the candidate computes
it once, with different instruction scheduling. Symbolic transfer establishes
the same complete initialized call state despite those differences. The checker
also compares the full set of initialized stack offsets, the argument registers,
unaltered input/output memory, stack restoration and all callee-saved registers.

The scoped checker recognizes only push/pop, immediate stack adjustment,
MOV/MOVUPS/MOVAPS, LEA, one direct CALL and RET. Every memory operation must be
within the bounded input scale region or the local stack frame. Aligned stores
are checked against the ABI entry alignment. Unknown instruction forms fail.
No branch, concrete target execution, emulator runtime or external service runs.

Fourteen negative controls mutate actual instructions: stack size, bound,
each scale source, count, scratch pointer, left/right endpoints, direction,
driver count, call target, return pointer, truncation and extension. Both
compiler and target schedules passing the same explicit contract supply the
positive control. Symbolic input bytes cover all 48-byte scale bit patterns;
these are not sampled numerical tests or runtime differential evidence.

## Reproduce

From repository root, with installed rustc 1.95.0, Python, Capstone and
pyelftools:

```sh
python3 research/work-items/RE-004-i3913-fees-rebuild-solvency-bridge/replay.py
make doctor verify > work/worker28/doctor-verify-final.log 2>&1
make reproduce > work/worker28/reproduce-final.log 2>&1
git diff --check
```

The no-argument replay resolves paths relative to itself, rebuilds twice,
replays the prior driver dependency, and regenerates observations and comparison
records under ignored `work/worker28/solvency-bridge/`. If an archived comparison
exists it must equal the regenerated record. No absolute checkout path enters
the archived results. No more than one compiler process runs at a time.
`verification.txt` records final command outcomes. Full suite/catalogue testing
remains assigned to the coordinator.

## Assumptions and remaining gaps

Valid input and writable output storage, ordinary SysV alignment, non-overlap
with this local frame, and valid pointer lifetimes/aliasing are premises of the
unsafe candidate. The external driver may mutate its reachable output, scratch,
bound and traversal memory, but must honor its ABI, preserve callee-saved state
and not retain stack pointers beyond return. The checker does not model the
helper's writes or unwinding; it proves the bridge's inputs and normal-return
transport, conditional on that summary. Candidate Rust ABI is pinned to this
compiler, not promised across compiler versions.

Exact bridge code generation remains unmatched. The driver proof itself still
binds external TLS/registry/traversal helpers; whole helper and data closure,
parallel splitting/cancellation, result construction, and all-quantity fee
solvency behavior remain open. Next recover `0x3ebec70`'s split/serial traversal
against the now completely checked outer bridge and existing driver boundary.

# RE-004 #3913: complete scale-bridge call-state recovery

Component: fees. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline: `6f99db17d` (earlier worker commits remain unchanged).
Scope: complete FDE `0x457cbf0..0x457ccac`, 188 bytes, ELF virtual addresses.
Claim: independently authored Rust with a complete, bounded static call-state
comparison. **Compiler extent remains 180 bytes, not a raw byte match.**
No component gate, whole-node identity or scheduler behavior claim.

## Missing proof closed

The preceding `RE-004-i3913-fees-rebuild-traversal-abi` packet leaves this
outer bridge as an unexplained 180/188-byte mismatch. This packet checks the
entire original and compiler bodies with independent symbolic byte-transfer
rules and an explicit call contract, instead of deriving success from a shared
relocation mask. The complete call state and ordinary return agree despite
different address scheduling. Source names and original source types remain
inferred. The related new main packet `fees-ownership-split-tls` covers another
scheduler dispatch; it does not provide this bridge comparison.

The existing fee component paths, byte-window records and digest-bound seed
catalogue were inspected. No matching bridge registration was found; seed
candidates are explicitly empty. No shared registry or prior packet changes.
The prior driver recovery and numerical classifier are dependencies, not new
credit here. This packet closes a concrete ABI/layout proof gap rather than
claiming the unresolved traversal itself has been recovered.

## Observations and contract

`observations.txt` is the complete compact original instruction listing.
`comparison.json` records full FDE/CIE bytes, the helper FDE, caller bytes,
source/target/compiler hashes, exact symbolic read/write spans and tool versions.
The authenticated call at `0x36a5cb2` reaches this bridge; the sole bridge call
at `0x457cc9b` reaches `0x3ddba40`.

At that call, the checked state is:

| Argument/state | Observed value |
| --- | --- |
| RDI | Original output pointer, opaque size |
| RSI | Stack traversal record, 112 bytes including trailing scale copy |
| RDX / RCX | Separate 48-byte scale copy / length 6 |
| Record +0 / +8 / +16 | Length 6 / same separate scale pointer / original input pointer |
| Record +24 | Pointer to one uninitialized scratch byte |
| Record +32 | Pointer to initialized machine-word bound, `usize::MAX` |
| Record +40 / +48 / +56 | 0 / `usize::MAX` / direction byte 0 |
| Record +64..+112 | Input bytes +48..+96, unchanged |
| Separate scale copy | Same input bytes +48..+96, unchanged |
| Ordinary return | Original output pointer; entry stack and callee-saved registers restored |

The scratch byte, bound, traversal record and separate scale array occupy
nonoverlapping stack intervals. Record padding +57..+64 is unconstrained and
never treated as initialized data. The checker verifies aligned vector stores
using the x86-64 entry-stack alignment premise. Both arrays preserve arbitrary
bit patterns, including zeros, signed zeros, infinities and NaNs: no numerical
operation is performed. Original captured pointer fields are passed through,
not dereferenced or assigned invented meanings.

## Independent Rust and comparison method

`bridge.rs` is MIT Rust, based on the earlier independently authored layout
candidate. Explicit byte-preserving copies and field initialization express the
observed two-copy contract. `MaybeUninit` preserves the scratch/padding boundary.
The candidate's 16-byte local alignment is a valid realization of observed
aligned stores, not proof of the original source type's alignment.

Two sequential rustc 1.95.0 builds produce identical complete 180-byte bodies
and the same single `R_X86_64_PLT32` relocation to declared external `drive`.
The actual relocation at offset 164, addend -4, is bound by `S + A - P` to the
observed helper `0x3ddba40`. `compiler.bin` is untouched compiler output;
`bound.bin` changes only that relocation field. No opcode copying, padding,
truncation, hand assembly, top-level crate or external dependency is involved.
There is no aligned-byte score for unequal extents, and no normalization mask.
The observed helper destination is an explicit binding, not independent proof
of its implementation. Earlier driver evidence supplies that separate work.

`replay.py` statically propagates symbolic byte vectors and pointer provenance
through every decoded instruction in each body. It accepts only the present
straight-line instruction vocabulary, one declared call and one final return;
unsupported instructions fail. It asserts the contract above independently for
each body, then compares their call states. This is a small purpose-built static
transfer checker, not a general x86 verifier or machine-checked theorem prover.
No captured instruction or generated executable is loaded or run.

The call is abstracted as arbitrary caller-saved-register clobbering with normal
Rust ABI return. Premises: readable input, valid output for the helper, standard
ABI preservation, valid memory/lifetimes/aliasing, and no helper retention of
stack pointers. Effects inside the external helper are unproved; its contract
must permit the scratch byte to start uninitialized. Panic/unwind and abnormal
helper exits are not modeled (candidate built with panic=abort).

## Replay, controls and validation

From repository root on the authorized Linux build checkout:

```sh
python3 research/work-items/RE-004-i3913-fees-rebuild-scale-bridge/replay.py
(cd research/work-items/RE-004-i3913-fees-rebuild-scale-bridge && sha256sum -c MANIFEST.sha256)
make doctor verify > work/worker28-doctor-verify.log 2>&1
make reproduce > work/worker28-scale-bridge-reproduce.log 2>&1
```

Python, pyelftools, Capstone and pinned rustc 1.95.0 are required. Builds are
sequential, offline, edition 2024, library object output, opt-level 3,
panic=abort, relocation-model=static, warnings denied. These are comparison
options, not a recovered whole-node build recipe. Replay writes only ignored
`work/worker28/scale-bridge/`, never tracked files. Archived JSON must match
regeneration exactly.

Twelve changed operands are rejected by the call-contract checker: scale source,
scale destination, second scale source, count, capture source, scratch/bound
aliasing, initial bound, both range endpoints, direction, call count and helper
destination. Truncating the return or appending an instruction is also rejected.
A positive control moves scratch to another unused stack byte and must pass;
this demonstrates that the semantic checker is not just a body-hash oracle.
The first control attempt used that valid scratch relocation as a negative and
failed as expected; it was corrected to alias scratch with the bound. No checker
condition was weakened to accept a faulty candidate.

`make doctor verify` and `make reproduce` passed. Full suite/catalogue checks
remain coordinator-owned. Exact verification summary is in `verification.txt`.

## Remaining gaps

The 8-byte extent difference, original source layout/type identity, helper side
effects, complete scheduler/splitting/cancellation closure, diagnostic allocation,
floating-point environment and integrated solvency result remain unresolved.
This proof establishes the bridge's normal call/return contract under stated
premises, not whole-function contextual equivalence with arbitrary external code.
Next: close `0x3ebec70` scale splitting and serial traversal using the now checked
bridge and driver boundary, then replace the outer solvency stand-in.

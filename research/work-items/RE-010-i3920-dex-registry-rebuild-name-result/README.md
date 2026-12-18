# RE-010 #3920: complete disabled-state Result visitor compiler candidate

Component: dex-registry. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `28db14324bba70fec04fd2692ad2adbec7958044`. MIT, independently authored Rust.

## New question and overlap

Can the complete `&str -> Result<Disabled,u64>` visitor, including construction
and propagation of its error payload, be reproduced by ordinary Rust?
The existing codec exposes `Option`, and RE-007-hip3-disabled-state-codec-115
already establishes the recognition semantics. Those are reused, not claimed
as new discoveries. The new deliverable is a complete compiler candidate,
error-boundary tests and a raw object/relocation comparison for the previously
unregistered FDE. No prior record-fallible or validator work is repeated.
`focused-inputs.json` pins the exact component/seed records and the empty
selected-window overlap result, rather than a changing complete registry.

## Original evidence and assumptions

`observations.json` pins the exact target bytes, ELF VAs and file offsets;
`target.asm` contains the complete 199-byte FDE `0x2b954f0..0x2b955b7`.
The retained FDE/CIE and decoded CFG support that extent: all 58 instructions
are decoded, the length jump table's destinations are inside the body, and
returns close each recognized arm and the error arm. No inferred comment seed
is used as a boundary. Incoming caller ownership remains unresolved.

The existing four-name recognition mapping is freshly authenticated by the
17-entry table at `0x6075a8`, inline comparisons and SSE constants. The only
call, `0x2b955a2 -> 0x2cf1360`, receives the original input slice, expected-name
pool `0x644cbe8` and count four. Its returned RAX is stored at output+8; byte
one is written at output+0. Success writes tag 0..3 at output+1 and zero at
output+0, leaving other bytes unspecified. The pool's four pointers are
resolved through **R_X86_64_RELATIVE addends**, not raw on-disk pointer words.
An initial extraction used those raw words and failed the expected-name
assertion; this was corrected before accepting any result.

`candidate.rs` is a whole Rust function, not machine-code transplantation.
The Result layout and `u64` opaque error payload are inferred from those
stores. `#[cold]` on the external error boundary is a compiler experiment,
not a recovered source annotation. The external declaration is not a recovered
error constructor. `harness.rs` supplies a deliberately explicit test boundary
that checks all expected names and returns an input-dependent opaque word.
It verifies zero error calls for recognized names and exactly one otherwise.
No native ABI or heap ownership is attributed to that test helper.

## Compiler comparison and verification

From repository root, with Python 3.12, pyelftools, Capstone, and rustc
1.95.0 (59807616e 2026-04-14):

```
python3 research/work-items/RE-010-i3920-dex-registry-rebuild-name-result/replay.py
make doctor >work/w38/doctor.log 2>&1
make verify >work/w38/verify.log 2>&1
make reproduce >work/w38/reproduce.log 2>&1
```

Replay has no required arguments. It authenticates its manifest, whole target,
focused bytes, FDE range, table branches, pool relocations and data constants;
then builds only authored Rust. It uses one compiler process at a time, no
Cargo dependencies, no network and no captured-code execution or emulation.
Compiler flags: edition 2021, overflow-checks=yes, codegen-units=1, opt-level
0 and 3 for tests; opt-level=3, crate-type=lib, emit=obj for the comparison.
All invocations and executable inputs are visible in replay.py. Scratch output
is confined to work/. No historical Git object is needed.

`offline.log` retains the original raw comparison: target **199 bytes**,
candidate **187 bytes**, an **extent mismatch**. There are no normalization
masks, truncations, padded candidates or identity credit. Two fresh object
builds are byte-identical. The five text relocations bind the length table,
expected-name pool, two SIMD constants and external unknown_variant. The
17 jump-table relocations, four name-pool relocations and unwind relocation
are also retained. The source uses a GOT-indirect external call; #115 uses
a direct call. Return-block sharing and block order differ as well. Data
contents are checked separately from code layout; actual error-helper closure
is unresolved.

4,127 valid UTF-8 cases pass in both debug and release: all names, all prefixes,
ASCII substitutions at every name position, case changes, embedded/trailing
NUL, Unicode lookalikes, empty and 4,096-byte inputs, and lengths 0..19. Invalid
UTF-8 is outside the `&str` contract. Four semantic mutants are rejected:
wrong case, swapped tag, changed error input, and false success. Each of 199
single-byte code corruptions changes its authenticated digest; these are
integrity controls, not target behavioral execution. The oracle uses the
statically authenticated exact-name mapping and the explicit test helper.

Replay also passes from two isolated absolute roots under work/, containing
only this packet and a copied target artifact. Their stdout is identical,
including compiler-object hashes. Doctor, verify, reproduce and diff checks
pass. Full-suite/catalogue review belongs to the coordinator.

## Remaining gaps

This supplies a complete visitor candidate at an explicit helper boundary,
not integration into serde, recovery of the error constructor, allocation or
unwind semantics, caller ownership, native ABI stability, or complete node
identity. The primary measured result is unmatched. No gate change requested.
Next: recover the constructor at `0x2cf1360` and its ownership contract before
replacing the test boundary or integrating an error-bearing public API.

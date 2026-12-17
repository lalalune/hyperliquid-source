# RE-004 #3913: independently bind fee-solvency calculation references

Component: fees. Target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This is a partial compiler-reference proof, not complete function identity.

## New result and overlap

The existing `RE-004-node115-solvency-byte-match` reconstructed the complete
`0x36a58d0..0x36a5d40` extent, but its verifier checked decoded relocation
addresses against one shared whitelist. It did not independently predict which
compiler symbol belongs at each operand. This packet rebuilds that MIT Rust
and resolves **14 of 34** references before reading the measured owner's
operands. Six threshold references, five FMA calls, and three scale-array
references now have independently predicted destinations. The remaining 20
references retain their exact original masks.

| Measurement | Before | After |
| --- | ---: | ---: |
| Compared complete FDE extent | 1,136 | 1,136 |
| Raw-equal bytes | 1,002 | 1,058 |
| Masked relocation bytes | 136 | 80 |
| Equal bytes outside masks | 1,000/1,000 | 1,056/1,056 |
| Whole body raw-equal | false | false |

The raw count includes two coincidentally equal bytes inside unresolved fields;
they are not treated as resolved references. No registry or gate is edited.
The volume-window scan was investigated first but rejected as overlapping
`RE-001-i3913-fees-expecting-and-business-refs`; its existing complete match
receives no new credit here. The fee catalogue, seed catalogue, component
implementation paths and fee byte-window shard were checked.

## Evidence and independent predictions

All addresses are ELF virtual addresses. The replay decodes the original FDE
and CIE, validates the 1,136-byte extent, decodes every instruction, checks local
branch destinations, and authenticates calls from `0x36a2e1c` and `0x36a2eba`.
The compact original instructions are in `observations.txt`; FDE/CIE bytes,
source/target hashes, all placements and all residual fields are in
`comparison.json`.

* `5e-6` has exactly one eight-byte-aligned occurrence in `.rodata`, at
  `0x459388`. The six compiler constant relocations bind to that occurrence.
* The complete `[1.0, 0.2, 6.0, 0.1, 2.0, 40.0]` array is unique at `0x79d4d0`.
  Compiler symbol addends `-4`, `12`, `28` independently predict the three
  16-byte loads. Selecting a neighboring array member is rejected.
* The separately source-built compiler-builtins FMA entry has the exact
  17-byte body at `0x63f0210..0x63f0221`. Its prior evidence is
  `RE-002-node115-public-rust-dependency-recovery/fma/comparison.json`.
  This replay verifies its source bytes, hashes and FDE, then finds the sole
  `R_X86_64_RELATIVE` slot referencing it: `0x64e0fd0`. All five compiler FMA
  GOT relocations bind to that slot. The dependency recovery is credited to
  the prior packet, not claimed as new work.

Only actual compiler `PC32`/`GOTPCREL` fields are written, using `S + A - P`.
No target instruction bytes are transplanted. Exact reversal restores the
compiler's original body hash. `partial.bin` is the resulting compiler body,
not a linked executable. Ambiguous scalar constants such as 1.0 are left open;
no nearest-address or first-occurrence rule is used.

## Replay and controls

From the repository root on the authorized Linux checkout:

```sh
python3 research/work-items/RE-004-i3913-fees-rebuild-solvency-refs/check.py
(cd research/work-items/RE-004-i3913-fees-rebuild-solvency-refs && sha256sum -c MANIFEST.sha256)
make doctor verify
make reproduce
```

The checker builds the unchanged prior crate twice in separate ignored
`work/worker28/solvency-refs/build{1,2}` directories, with Cargo offline/locked,
`-j 2`, `RUSTFLAGS='-C save-temps'` and rustc 1.95.0. The prior manifest pins
edition 2024, opt-level 3, ThinLTO, overflow checks, panic abort and 16 codegen
units; its dependency graph is empty. Both function bodies and relocation
records agree, and the body equals the prior archived compiler body. Outputs
are regenerated under `work/worker28/solvency-refs`.

Each of the 14 destination-plus-eight perturbations and all 56 single-byte
corruptions in newly resolved fields is rejected. The array-neighbor control,
ambiguous-1.0 control, FDE extent, caller and complete instruction/relocation
boundaries are also checked. These are static reference controls, not runtime
or arithmetic differential tests. No captured or reconstructed executable runs.

The initial replay exposed a different FMA CIE augmentation, resolved using
the repository's existing FDE decoder. Capstone reports a two-byte displacement
for the eight-byte `66 0f 10 05 disp32` MOVUPD at `0x36a5c42`; the checker
validates its explicit encoding and four-byte field instead. Neither assertion
was silently discarded. See `verification.txt` for command outcomes.

## Assumptions and remaining gaps

The reused candidate's second-pass function is explicitly a stand-in. Its call
at `0x36a5cb2` remains unresolved, as do LazyLock initialization, diagnostics,
allocator/Once references, and ambiguous scalar references. Neither the
stand-in nor the lazy state is claimed to behave like the target. FMA helper
entry identity does not qualify the runtime floating-point environment or its
entire helper closure. Source field names remain inferred.

This work improves reference qualification only. No full fee-schedule behavior,
native ABI, whole-function raw identity, component completeness or gate change
is claimed. Next: recover the actual second-pass calculation and its closure,
then replace the stand-in before asserting complete solvency semantics.

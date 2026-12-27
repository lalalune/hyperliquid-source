# RE-010 #3924 · Liquidation group selectors, partial comparison

Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. **Both selectors remain open.**
The two registered comparisons use the unplaced compiler objects. Each
retains all four differences outside the compiler fields and neither
qualifies as a match. The placement experiment is reported separately.
No gate changes.

| Layout | Complete FDE | State offset | Raw | Outside 16 fields | After peer placement |
| --- | --- | ---: | ---: | ---: | ---: |
| Timed | 0x523f7f0..0x523ff15 | 0x7c0 | 1,765/1,829 | 1,761/1,765 | 1,825/1,829 |
| Recording | 0x523ff20..0x5240645 | 0x1330 | 1,765/1,829 | 1,761/1,765 | 1,825/1,829 |

## Rust and controls

[build.py](build.py) uses the actual
[central selector](../RE-010-i3924-ad23-liquidgroup-selectors/groups.rs),
the integrated L1Map and the B19 classifier files. It repeats the
central MaybeUninit and opaque metadata substitutions directly. It
does not need the missing RE-010-i3924-ad23-liquidgroup module imported
by the central verifier. This is a code-generation probe only. It
omits the custom allocator declaration and uses the Rust default.
The probe is compiled to objects with ThinLTO, 16 codegen units, checked
overflow, inline threshold 225 and PHI folding threshold 0. It is never
linked into an executable or run. The allocator, classifier and called
tree implementations are outside this comparison.

In the two controls the inner bound is `assets.len() > 10_000`. Writing
the equivalent `!(assets.len() <= 10_000)` reproduces the target's unsigned
comparison with 10,001 instead of 10,000 and the corresponding branch
condition. The two changed bytes are at +0x3ae and +0x3b3. The control
retains six differences after placement. All four complete compiler
bodies remain in [objects.bin](objects.bin), candidate then control
for each row in table order.

The candidate layouts differ at +0x54..0x55 and +0x183..0x184 only.
For each, recover the common destinations from the other node layout
and write signed S + A − P into the sixteen four-byte compiler fields.
This is target-assisted placement. The comparison includes the complete
CIE, CFA program, personality, LSDA, types, nine call sites and filters
exposed by the repository unwind reader. Those records agree in both
layouts. The two builds run with Rust 1.95.0 on macOS arm64 targeting
Linux x86-64 and on emulated Linux x86-64 gave identical candidate
bodies and relocation descriptors.

## Remaining difference

At +0x5f0 and +0x5f5 the node reloads RAX from [RSP+0x28] then RCX
from [RSP+0x30]. Rust reloads RCX then RAX. These two loads have distinct
destination registers and stack locations. The comparison keeps the four
differing bytes at +0x5f2, +0x5f4, +0x5f7 and +0x5f9 unmasked. It does
not move instructions or infer whole-function behavior from this pair.

Exploratory builds with inline thresholds 225, 235, 250 and 265 gave
the 1,829-byte extent. At 220 the default-allocator probe gave 1,339
bytes, at 280 it gave 2,464. Trying different explicit iterator projections,
previous-row assignment before or after the inner loop, 3–32 codegen
units at selected counts and register-allocation heuristics did not
resolve the two reloads. The four stored bodies are the reproducible
comparison; no search over these other variants is needed for replay.

## Replay

From the repository root, with the pinned capture as data and Rust 1.95.0
with the x86_64-unknown-linux-gnu standard library installed for the build

```sh
p=research/work-items/RE-010-i3924-group-reloads
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B tools/run_tests.py tests --only tests/test_group_reloads_115.py
```

The controls swap layouts, omit each field, perturb every placeholder,
alter a call-site range, exchange the source control and candidate, and
change fixed bytes including the outstanding differences.

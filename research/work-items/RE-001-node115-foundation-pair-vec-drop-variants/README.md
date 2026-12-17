# RE-001 #3906 · drop_in_place::<Vec<(A, B)>> layout variants (241/209-byte family)

Linux x86-64 hl-node #115 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only: the captured binary is read, never executed.

## Question

The 241-byte family of `node115-fp-abci-round-outcome-5a4eda0` (registered from placed bytes of
RE-001-i3906-foundation-relocations-wave3) drops a `Vec<T>` whose element is a pair of fields with out-of-line drops:
the loop calls the first field's drop at +0 and the second's at a fixed offset, and the unwind path drops the remaining
elements through an out-of-line `drop_in_place::<T>`. Can project-authored Rust reproduce these bodies, and do the
callees agree with the model?

## Result: 19 new windows, 4,547 bytes (3,917 raw-equal), partial

* 19 complete .text FDEs are registered as
  [foundation-pair-vec-drop-variants](../../byte-windows/foundation-pair-vec-drop-variants.json), component
  `foundation`, dependency `rust-core` (compiler drop glue): 13 with 0x130-byte elements (B at 0xf0), 4 with 0x130
  (B at 0xb0), 1 with 0x1b0 (B at 0x178), all 241 B, and one 209-byte body whose B drop cannot unwind. The 630
  non-raw-equal bytes all lie in relocation fields.
* 3 FDEs that already have windows (`node115-fp-abci-round-outcome-2312100`, `-2dfb1e0`, `-5b26500`) pass the same
  checks and are controls only (no credit).
* 4 FDEs are relocation-qualified but rejected (0x5a4eda0 and 0x56373e0 already registered; 0x563d3e0, 0x5a54a40 not):
  their element drop is the 60-byte form without the terminate pad while the Vec drop is the unwinding form. No
  compiled model gives that combination, so they stay open.

## Method

* [build.py](build.py) `--generate` writes [harness/bin/src/main.rs](harness/bin/src/main.rs): `Vec<T<X, Y, U>>` with
  `T = repr(C) (A<X>, B<Y, U>)`, word-array fields with `inline(never)` drops (A may panic; B may panic when U = 1
  and cannot unwind when U = 0), 8 layouts.
* `--build` compiles it with rustc 1.95.0 (release, opt-level 3, overflow-checks, ThinLTO, codegen-units 1,
  tikv-jemallocator: the recipe of [struct-vec-drop-variants](../RE-001-node115-foundation-struct-vec-drop-variants/))
  and stores the 8 Vec drops and 8 element drops in [bodies.bin](bodies.bin) / [bodies.json](bodies.json).
* `--match` keeps an FDE only when, for one model: the Vec drop is relocation-qualified equal; the sdallocx and
  panic_in_cleanup GOT slots and the `_Unwind_Resume` entry equal the `fixed_destinations` of struct-vec-drop-variants;
  there is exactly one A-drop, one B-drop and one element-drop destination, each a complete FDE start; and the
  element-drop FDE is relocation-qualified equal to the compiled `drop_in_place::<T>` of the same model and itself
  calls exactly the same A-drop and B-drop destinations. That last check ties each window to one element type.

## Limits

* Field types are layout-equivalent representatives; the real element type and the A/B drop bodies are not identified
  or matched here (they are per-type callees, only checked to be FDE starts used consistently).

## Reproduce

```
python3 research/work-items/RE-001-node115-foundation-pair-vec-drop-variants/build.py --generate --build --match
python3 -m unittest tests/test_foundation_pair_vec_drop_variants_115.py
```

[offline.log](offline.log) holds the commands and outputs behind every number above.

# RE-010 #3914: byte identity of the node #115 two-kind signature tracker `add` function

Component `l1-shared` (issue #3914, gate `identity`). Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is never executed.

## Result

`probe/`, built by `cargo +1.95.0 build --offline --locked --release` (opt-level 3, ThinLTO, overflow checks, default
codegen units, no registry dependencies), contains a function equal to the complete FDE `0x368eeb0..0x368fa2f`
(2,943 B) in every non-relocation byte: 2,831 of 2,831, with 112 bytes masked in 28 four-byte fields. Two builds are
identical.

`verify.py` checks every field against its exact target address, and checks that the probe field reaches the matching
symbol, import or library source `Location`. The one first-party `Location` is pinned in the target only
(`l1/src/raw_signature_tracker.rs:231:9`); the probe's names its own file.

This is a second instance of the generic function in `RE-010-node115-signature-tracker-add` (`0x368fa30`).

## Observations

- The only direct caller is at `0x3f0e48e`.
- The entry key, the digest and the recorded value occupy no space. Both signer kinds are 20-byte keys, passed as two
  options (tags at `+0x0` and `+0x15`).
- A signer of the first kind must be in the map `rcx`, one of the second kind in the ordered set behind `r8`.
- The quorum function `0x3686fc0` takes the votes, the map, the address of the tracker field at `+0x38`, and the set.
  It passes that field to `0x41f7c40`, which loads an `f64` from it and returns true when it is zero.
- The weight test `0x430a340`, reached through the GOT slot `0x64e8ce8`, multiplies by an `f64` at `+0x20` of the map's
  structure.
- The vote count limit (2,200) and the final collection of ten entries are the same as in `0x368fa30`.

## Inferences (needed for byte equality; names are ours)

- The membership test takes the signer by value.
- The weight type differs from the plain integer weight of `0x368fa30`. With one shared type the B-tree search
  `0x35be880` is imported by ThinLTO and inlined; here the target calls it.
- The first signer passes through a temporary that is reused for the second one.
- The vote count is a free function in a different module from the tracker.
- The loop variable has no drop glue (`ManuallyDrop` in the probe). Other source forms may have the same effect.
- The unused test for a vote under another digest is the same as in `0x368fa30`.

## Limits

- Only this function body is claimed. Six callees in the probe are stand-ins whose size differs from the target, so
  only their call boundary is compared: `0x4351a50` (909 B, probe 2,426), `0x3dd47d0` (834, 1,245), `0x3686fc0` (766,
  560), `0x3ce23d0` (998, 1,109), `0x3f184c0` (280, 290) and `0x3f17750` (346, 364). Of these `0x4351a50`, `0x3dd47d0`
  and `0x3686fc0` are not registered by any packet.
- The probe's two share formulas are approximations of the unmatched `0x41f7c40` and `0x430a340`.
- The allocator and panic slots are pinned by address; the target has no symbols to confirm their names.

## Reproduce

```
python3 research/work-items/RE-010-node115-signature-tracker-pair-add/verify.py
```

`--write` regenerates `records.json` and `body.bin`; without it the run fails on drift. `offline.log` holds one
verifier run and one run of the probe's own behavior assertions (the probe is our code, not the target).

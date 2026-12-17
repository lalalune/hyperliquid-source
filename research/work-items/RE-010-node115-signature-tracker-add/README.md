# RE-010 #3914: byte identity of the node #115 raw signature tracker `add` function

Component `l1-shared` (issue #3914, gate `identity`). Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is never executed.

## Result

`probe/`, built by `cargo +1.95.0 build --offline --locked --release` (opt-level 3, ThinLTO, overflow checks, default
codegen units, no registry dependencies), contains a function equal to the complete FDE `0x368fa30..0x369057e`
(2,894 B) in every non-relocation byte: 2,774 of 2,774, with 120 bytes masked in 30 four-byte fields. Two builds are
identical.

`verify.py` checks every field against its exact target address, and checks that the probe field reaches the matching
symbol, import or library source `Location`. The one first-party `Location` is pinned in the target only
(`l1/src/raw_signature_tracker.rs:231:9`); the probe's names its own file.

## Observations

- The only direct caller is at `0x3c3c767`.
- For each signer the function checks that the signer is known, that the entry is not already finished, and, for a
  vote set that does not exist yet, that the signer's count of votes in unfinished sets is below 2,200. It then records
  the vote in two maps. When the quorum test `0x36874e0` changes from false to true it marks the entry done and returns
  a clone of the vote set.
- After the loop, if twice the number of entries exceeds 2,200 (or overflows), it collects ten entries and frees them.

## Inferences (needed for byte equality; names are ours)

- The second signer kind is uninhabited in this instantiation, and the digest type is zero-sized.
- The signers come from a wrapper iterator whose `next` is not `#[inline]`, so it is inlined only at the ThinLTO step.
- The loop has a `continue` for a replaced earlier result. The extra loop edge decides a register spill.
- A test for a vote under another digest is computed and not used (`_conflict`). Without it the function is 2,818 B.
  The ten collected entries are unused as well. Both look like inputs of removed or disabled logging; that is a guess.

## Limits

- Only this function body is claimed. Seven distinct callees in the probe are stand-ins whose size differs from the
  target, so only their call boundary is compared: `0x4353610` (889 B, probe 2,395), `0x3dbb3a0` (783, 1,223),
  `0x3cd6e10` (984, 1,192), `0x3ccdac0` (496, 578), `0x3f15e80` (362, 371), `0x3f16f70` (346, 364) and
  `0x3ce3660` (359, 358). Of these `0x4353610` and `0x3dbb3a0` are not registered by any packet.
- Of the other generic instances of the tracker, `0x368eeb0` is in `RE-010-node115-signature-tracker-pair-add`.
  `0x368acd0`, `0x368b9d0`, `0x368c5b0`, `0x368d380`, `0x368e2e0`, `0x537aa60` and `0x537b870` are not reproduced.
- The allocator and panic slots are pinned by address; the target has no symbols to confirm their names.

## Reproduce

```
python3 research/work-items/RE-010-node115-signature-tracker-add/verify.py
```

`--write` regenerates `records.json` and `body.bin`; without it the run fails on drift. `offline.log` holds one
verifier run and one run of the probe's own behavior assertions (the probe is our code, not the target).

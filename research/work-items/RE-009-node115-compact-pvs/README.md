# RE-009 / #3923 · Compact Exchange row 27 (pvs)

Storage and ABCI, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `cfbbd92f04f73042c6cc33638338702a7276cbc0`.
The [named comparison](../RE-009-node115-rmp-exchange-quantity-subtrees/README.md)
already gives the successful tree. This packet follows lazy construction at
both levels, resolves overlapping input pointers and models where a failed
second child stops writes. [Rust](pvs.rs) projects one materialized image
directly into the ABCI crate's ReductionRow.

## Evidence

Run `bash research/work-items/RE-009-node115-compact-pvs/replay.sh` from
the repository root. [Offline output](offline.txt) includes selected ELF VA
spans with bytes, relative relocations and the test runs. Whitespace and
unrelated nearest-symbol annotations removed. No operand masks.

* [Compact writer](../RE-009-node115-checkpoint-to-root-slots/README.md)
  0x54811d4 and capture 0x4e34f75 select +0x4240. Assuming intact pointers,
  (0x278−0x128)/8 = entry 42. At 0x544269d the +0x150 load feeds stack
  +0x1c0, pair (0x1c0−0x10)/16 = 27 with descriptor 0x64a84d0.
* Descriptor +0x20 constructors 0x35c3150 and 0x46f53f0 each request
  48 bytes, set both 24-byte cells to vacant (2^63+1) and publish length 2.
  Their +0x18 visitors 0x35c31a0 and 0x46f5490 each pass two singleton
  lists to 0x41ae280. Outer entries use 0x6465368 at offsets 0 and 8.
  Inner entries use 0x64828c8 and 0x6484b28 at those same relative offsets.
* Thus mptc's second pointer aliases ptc at +0x4248 and ptc's second
  pointer reaches +0x4250. Neither contributes a word. The second constructor
  jumps via 0x64df4f8 to a fresh zero-count buffer. At 0x41d6980 only the
  destination is read. Zero minus its tag overflows exactly for 2^63,
  yielding status 4 without an append. The first constructor sets capacity
  0x8000 and count zero. 0x14199b0 appends the unchanged qword inline
  when free space exceeds eight. Empty hashes assume fresh leaves.
* 0x41ae29e returns 1 for a leaf destination, then the length guard returns
  3 for a non-pair. Vacancies trigger constructors at 0x41ae31d/39e before
  visits at 0x41ae2ea/36d. Both loops exit on AL != 4. With a preexisting
  pair in place of mptc's empty leaf, status 0 propagates through both
  levels after the mptc write and before ptc construction. No rollback
  appears within these visitors. Reachability of malformed cells is open.

## Comparison

Same synthetic 0x42c8 image (zero, u64::MAX) before and after. Base emits
ten rows without 27. The isolated projection adds four ordered leaf paths.
Expected hashes use [reference rows 13.1 and 24](../RE-009-node115-compact-exchange-root-fragment/reference.tsv)
and the [empty vector](../../../src/node115-abci-blake3/tests/blake3_vectors.rs).
Two tests pass including bad lengths, 18 single-bit perturbations across
the field and neighbors, and malformed destinations. The final expected
failure shifts the source by one byte in work/ and breaks 27.0.0.

Static only. Size is a harness constraint. No height validation in the
projection, producer validation, allocation failure, spill, unwind, caller
cleanup, full root, execution, code match or gate claim. Next trace whether
the caller can reuse a populated row across visits.

## Integrated replay

The archived output records the initial ten-row baseline. The current
probe compares row 27 of the ABCI fragment against the independent visitor
on the reference image and all 18 neighboring or in-field bit changes.
The one-byte shift must still fail the independent leaf digest check.
[Integration log](integration/offline.log) records the 129-image comparison.
For its historical commands use `rev=3432f8ec6edcec0dbb44dd6406af46c3b18fc808`,
the published projection corresponding to worker revision `a28dc8aad`.
The row 15 prerequisite landed in `2a256452d`.

# RE-011: node 115 leaf 0x38bee80, 96-byte ABI head check (PARTIAL, not byte-equal)

- Component: evm (issue 3918). Target: Linux x86-64 hl-node 115, artifacts/node/115/hl-node,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Unrebased ELF VAs. Static only.
- Claim status: **partial**. Localizes the function's semantics and reproduces its full compare sequence;
  the compiled bytes are not equal. No window is registered and no gate changes.

## Observations (offline.log)

- 0x38bee80..0x38bf114 is one .eh_frame FDE of 660 bytes with no LSDA and no calls (leaf).
- It has exactly one direct caller, at 0x38bfdbc inside the CoreWriter RawAction parser FDE 0x38bf120
  (that parser is identified in RE-011-node115-evm-closure).
- The body starts with `cmp rsi, 0x60` (input length at least 96 bytes) and then compares 74 distinct
  input bytes with zero: bytes 0..11 (address padding of word 0), bytes 0x20..0x3e (word 1 high bytes) and
  bytes 0x40..0x5e (word 2 high bytes). Byte 0x3f (low byte of word 1) is compared with 0x40.
  Byte 0x5f (low byte of word 2) is not read.

## Inference

The function returns true when a 96-byte ABI head holds a left-padded address, a tail offset equal to 0x40 and a
third word below 256. harness/src/main.rs expresses that as `small(word) -> Option<u8>` and
`addr(word) -> bool` helpers. Which CoreWriter action uses it, and what the third word means, are not
established here. The caller then calls 0x38d3490, which this packet does not analyse.

## Build comparison

harness/ (rustc 1.95.0, opt-level 3, overflow-checks, thin LTO, no dependencies) builds `head_check` to
built.bin (655 bytes; `verify.py --rebuild` reproduces the same SHA-256). Against the target:

- the same 75 zero compares in the same order, and the same entry length guard;
- 167 target vs 166 built instructions, 23 differing normalized lines (offline.log has the diff).

The remaining difference is the tail: the target branches on `(word1 == 0x40) && address_ok` and returns
the word-2 result, while the build tests the address flag on its own and combines the rest with setcc/and.
Single-pipeline rustc builds, `&` versus `&&` forms, `Option<()>` and `?` forms, slice versus array-chunk
forms and moving the helpers into a second crate were tried in scratch builds and did not remove this
difference. Those were exploratory and are not reproduced here.

## Unknowns / next

- The source construct (or pass order) that keeps the branchy tail.
- The action ID that reaches 0x38bfdbc, and the decoder 0x38d3490.

## Verify

```sh
(cd research/work-items/RE-011-node115-head-check-38bee80-partial && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-011-node115-head-check-38bee80-partial/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-011-node115-head-check-38bee80-partial/verify.py --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_evm_head_check_38bee80_115 -v
```

## Further negative results (issue 3918 lane, 2026-12-19)

negative-results-i3918.json records a time-boxed (45 minute) follow-up: 51 more source forms (final-expression
grouping, return types bool/u8/Option/Result, helper loop forms, address and word helpers) and an 18-build
profile sweep (codegen-units 1/2/16 x thin/fat/no LTO), all rustc 1.95.0, compared with the shape() diff of
verify.py. Best: 649 bytes and 22 differing normalized lines (against 655 / 23 above); no byte match. The target's
tail branches on (address padding ok AND byte 0x3f == 0x40) and returns the word-2 result; every 649-byte build
branches on the address flag alone and returns ((offset == 64) AND word-2 result), whatever the source grouping,
return type or profile. No window is registered.

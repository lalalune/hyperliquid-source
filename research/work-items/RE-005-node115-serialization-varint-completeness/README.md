# RE-005: no inline bincode varint code outside the closed serialization list

- Component: `serialization` (issue #3907). The identity gate stays false; this packet changes no
  window, owner, inventory row or gate.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses. The binary is read as data and never run.
- Reference: main `bbe6537039` (2026-12-19T05:43Z). Closed list:
  [RE-005-node115-serialization-codec-closure/inventory.tsv](../RE-005-node115-serialization-codec-closure/inventory.tsv),
  SHA-256 `97ac992fda5129f957fbeeca851d9112e9d0271d814f03c681640f917a3149e3` (337 functions, 192
  owned by serialization). `verify.py` refuses another digest.
- Question: the closure README says it did not search for "a codec that was inlined completely into
  a non-codec caller" or "a codec with no call to or from any other codec". Does any #115 function
  outside the closed list carry bincode varint code of its own?
- Claim status: observation for the scan, the hits and the controls; inference for what the result
  means for the denominator (see Limits).

## Method

[verify.py](verify.py) reads only the binary and the pinned inventory.

1. Parses `.eh_frame` and takes every FDE that starts in `.text` (135,313; no start has two records).
2. Prefilter: the byte forms of every `cmp` that can carry 0xfa or 0xfb (`cmp al, imm8`; the 0x80
   group with an imm8 after ModRM, SIB and up to a 32-bit displacement; 16-bit forms after 0x66;
   imm32 forms). 7,226 FDEs contain one.
3. Decodes each candidate with capstone 5.0.7 and records varint features: a threshold `cmp` with
   0xfa or 0xfb; a decode dispatch `add -251`, `sub 251` or `lea -251(reg)` (the tag minus 251 that
   indexes the u16/u32/u64/u128 arms); an encode range `cmp` with 0x10000 or 0xffff; marker stores of
   0xfb to 0xfe.
4. A hit is a threshold plus a dispatch or a range test. Each hit is looked up in the closed list.
   Hits outside it must be in `REVIEWED_OUTSIDE` with a reason; any other hit fails the search, and so
   does a reviewed exception that stops being a hit.
5. Recall on the closed list: every one of the 337 functions is decoded in full, and each one with
   any threshold, dispatch or marker immediate must be a hit.
6. Controls (all must be rejected): a hit dropped from the closed list; the first 48 bytes of the
   varint usize size encoder `0x5822b90` planted at the start of a function outside the list
   (`0x3000010`); the range immediate of `0x5822b90` changed from 0x10000 to 0x20000 (the recall
   check must notice); the reviewed exception removed from the hit list.

## Results

| Check | Result |
| --- | ---: |
| `.text` FDEs scanned | 135,313 |
| Prefilter candidates | 7,226 |
| Candidates with a 0xfa/0xfb `cmp` but no dispatch or range test | 4 |
| Varint fingerprint hits | 22 (11 decode, 11 encode) |
| Hits on the closed list | 21: serialization 15, `dependency:vendored-crates` 5, consensus 1 |
| Hits outside the closed list | 1, `0x44ad030`, not a codec |
| Closed-list functions with any varint immediate | 21, all hits |
| Corrupted controls rejected | 4 / 4 |

The 21 functions hold all the varint immediates of the closed list; the other 316 carry none:

- decoders with `cmp $0xfb` and `add $-251`: `0x2cd79c0`, `0x2cd7ac0`, `0x2cd7bb0`, `0x5821150`,
  `0x5821250`, `0x5821340`, `0x5822490`, `0x58225c0`, `0x5822710` (serialization) and `0x2935ae0`,
  `0x5659e00` (vendored); in `0x5821250` the tag minus 251 indexes a four-entry jump table at
  `0x935bdc`;
- size encoders with `cmp $0xfb` and `cmp $0x10000` and no marker store: `0x58220e0`, `0x5822160`,
  `0x5822850`, `0x5822b90` and `0x29360e0`;
- writers that also store marker bytes, 0xfb and 0xfc (and 0xfd in `0x5822910` and `0x2935e30`):
  `0x5821f30`, `0x5822910`, `0x2935c50`, `0x2935e30`;
- `0x5823db0` (1,073 B), a consensus entry point with a varint size test inlined.

`0x44ad030` (2,468 B, no registered window at the reference commit) is a range gate on `%rbx`:
`cmp $0xfb,%rbx` at `0x44ad404` falls through to a store of status 0x158 at `0x44ad432` when the
value is 251 or more, and `cmp $0xa,%rbx` at `0x44ad43a` leads to a store of status 5 below 10. Its `cmp $0xffff,%edx` at `0x44ad0f2`
tests a `pmovmskb` mask. It reads and writes no varint.

No function outside the closed list carries bincode varint code of its own.

## Limits

- Inference: in #115 the fork's varint code is never inlined beyond these 21 functions. A codec
  inlined into a non-codec caller that encodes or decodes a length or an integer wider than a byte
  therefore either calls one of them, which puts it on the closure's call edges, or carries its own
  thresholds, which this scan would report. Codecs of records made only of `u8`, `bool` and byte
  arrays have no varint and are not covered here.
- Functions without an FDE are not scanned.
- The fingerprint depends on the compiler's lowering (`cmp` with 0xfa/0xfb, the tag minus 251,
  `cmp` with 0x10000/0xffff). A lowering without these immediates would be missed; the recall check
  only shows that none of the 21 known varint functions uses one.
- `records.json` holds the hits with their features and body digests; it is recomputed and compared
  on every run.

Next: search the same way for the fork's fixed-width read path (`SliceReader` length checks with the
`UnexpectedEnd` constructor) to cover byte-only records, then compare the 25 jump tables that the 192
windows dispatch through (listed by `lea` + `movslq` pairs) with their rebuilt objects.

## Reproduce

```sh
python3 -B research/work-items/RE-005-node115-serialization-varint-completeness/verify.py
python3 -m unittest tests.test_serialization_varint_completeness_115
```

Needs Python 3 with capstone 5.0.7; about 90 s. `--write` regenerates `records.json`.
[offline.log](offline.log) holds the output at the reference commit.

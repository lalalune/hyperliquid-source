# Partial: TrailingStopOrderAction Content decoder (#11389)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only.

## Result

| Window | Bytes | Relocation-field bytes | Equal outside them | Differing outside them | Raw-equal (fields unplaced) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `0x3a8cb60..0x3a8e36d` | 6,157 | 584 | 5,572 | 1 | 5,632 |

The raw-equal count includes 60 bytes inside unplaced relocation fields that happen to be zero in #115 too.

`0x3a8cb60` is serde `ContentDeserializer::deserialize_struct` with the derived visitor of
`TrailingStopOrderAction` (fields `asset`, `isBuy`, `sz`, `reduceOnly`, `retracement`, `activationPx`) inlined. The
source is the unchanged [RE-010 action harness](../RE-010-alt-action-deserializers/) built with rustc 1.95.0,
ThinLTO, 16 codegen units. The compiled function has the same length as the target FDE. Outside the relocation
fields (left unplaced, zero in `bodies.bin`), one byte differs: at offset 6079 the target has `or al, bl` (`08 d8`)
and the build has `or bl, al` (`08 c3`). Both are in the unwind cleanup that tests a drop flag (`bl`) and whether an
optional string owns a heap buffer before freeing it. The two forms are equivalent. This packet does not find a
source form that gives the target operand order, so the window is registered as partial, not as a match.

Owner: the visitor is first-party (`action-wire`); the generic body is serde code, so the window carries
`dependency: vendored-crates`. It was on the vendored-crates part 15 list.

## Method

`compare.py --build DIR` reads every object of a harness build, takes the functions whose symbol contains
`deserialize_struct` and whose length is the target FDE length, and keeps the one with most equal bytes (it must be
unique). It stores the body, its relocation records and the comparison. Without arguments it verifies the stored
files against #115. Two separate builds gave identical results (`offline.log`).

## Limits

- Partial: one instruction differs. Relocation fields are not placed; no value is taken from the target.
- Other near misses of the same harness on this list (`0x3a6f630`, `0x3adbc20`, `0x3ad8650`, `0x3b26da0`) have a
  different length (2 to 7 bytes) and are not registered.

## Files

`plan.json` (target window), `compare.py`, `comparison.json`, `bodies.bin`, `offline.log`, `MANIFEST.sha256`;
test `tests/test_trailing_stop_content_partial_115.py`.

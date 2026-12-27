# Three HIP-3 admission selectors (RE-010, #3924)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The existing [18-way selectors](../RE-010-i3924-ad23-hipkeys/) supply
the three unlinked Rust objects, relocation descriptors and compiler
data sections. This experiment resolves their operands. It adds no
new function, data table, owner or acceptance gate.

| Layout | Start | Raw before | After | Gain |
| --- | --- | ---: | ---: | ---: |
| Central | 0x2947ff0 | 1,663 | 1,801 | 138 |
| Recording | 0x52564e0 | 1,638 | 1,775 | 137 |
| Timed | 0x5256bd0 | 1,639 | 1,775 | 136 |

## Held-out verification

The predictor uses neither the selectors' linked instructions nor the old
bindings, jump-table addresses or branch lists. A control overwrites
all three selector ranges with zeroes at once and still reproduces the
same output. Each function has 10 PC32, 15 PLT32 and 11 GOTPCREL
fields of width four and addend −4. The formula is S + A − P, using
the address of the slot for GOTPCREL. All predictions are made before
the three linked bodies are read and compared.

- For each table, scan .rodata for the unique aligned base where
  the 18 signed entries lead to the destinations implied by the
  compiler's addends. This is a table-content search.
- Match central, recording and timed to CGU1 NoopAux, CGU2 LiveAux
  and CGU2 NoopAux respectively. Select the five map helpers from
  [the stride census](../RE-010-i3924-action-dispatch-map-single-dex-wave5/)
  and the parser from [the coin census](../RE-010-i3924-action-dispatch-perp-coin-parsers-wave4/).
  Each map helper must call the DEX parser for its layout.
- Specializations 7, 8 and 13 use strides 40, 48 and 56. Two
  specializations have stride 32. Our assignment uses the four-byte
  value collector for 6 and the one-byte value collector for 12.
  The widths are model labels, not proof of nominal value types.
  Switching the assignments changes just their two call fields in
  the central selector.
- Three external unwrap sites in 0x22e56a0 and 0x2382fa0 must agree
  on message, vtable and source location. Compare the compiler data
  and follow the vtable's first pointer for the row-error destructor.
- Look up unique relative GOT slots by role and find the unwind PLT
  stub from the dynamic import. The pair collector, singleton insert,
  propagated error destructor and set destructor use a measured group
  of registered callees for central and another for the other layouts.
  The collector at 0x5348180 is qualified outside relocation fields
  only. This packet does not promote its body.

The role assignments are empirical and were developed from #115 and prior
evidence. They do not predict link order independently or prove helper
semantics. This is target-assisted placement of existing Rust objects.
No fresh Rust build or execution of captured code is claimed.

## Replay

From the repository root, with the pinned artifact available as data

```sh
python3 -B research/work-items/RE-010-i3924-hipkey-relocation-fields/verify.py
python3 -B tools/run_tests.py tests --only tests/test_hipkey_placement_115.py
```

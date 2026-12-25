# RE-010 #3912: 13 action-wire copies get the compiled body with their own texts

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Method and rules of the fields: `RE-001-node115-relocation-engine/README.md`.

## Question

The registry held these 13 windows as copies of another window with the same code shape. Slices a to h refused to fill them, because the
text or table that #115 has behind an operand is not the one in the compiled source: the body of 0x46cd0c0 (`RegisterReferrerAction`,
`code`) stood for 0x46d3550 (`CreateSubAccountAction`, `name`), and so on. Which compiled body is the right one?

## Result

Two packets on main had already compiled bodies with the right texts for exactly these windows, but the registry rows did not use them:
12 are in `RE-005-i3912-ledger-copy-bindings`, one (0x2940140) in `RE-005-i3912-order-type-trigger`. `rows.json` names the body
of each window. The rows now stand on these bodies and their fields are filled. Id, owner and tag stay as they were; the replaced row is
in `prior_candidate`. For 0x59d83a0 that is the row of `RE-001-node115-operand-content-audit`, which had placed `expiresAfter` only.

| | |
| --- | ---: |
| windows, bytes | 13, 3,182 |
| raw-equal windows after | 13 |
| fields filled | 83 of 83 |
| predicted without reading the field | 0 |
| only read from #115, under the owner's decision of 2026-12-17 | 83 |
| of these, supported by nothing but operand and destination type | 57 |
| constants of the compiled bodies found in #115 behind the filled field | 24 |

`rebuild.py --texts` checks the last line: the bytes that the packets recorded from their compiled objects (`CreateSubAccountAction`,
`name`, `u`, `n`, `v`, `s`, `A`, `B`, `t`, `expiresAfter`, two error messages, a panic text, the length table and the five names of `Tif`)
are at the addresses that the fields reach. In the count above such a field can still be under "nothing else", because the engine
itself does not read these records.

## Limits

- Calls and code pointers are read from #115. Their callees were not compared here.
- The owners of 0x2921010, 0x44d4580, 0x2415210, 0x4220170, 0x54a9a40, 0x2edfcf0, 0x14651b0, 0x5c3edf0 and 0x2940140 look doubtful: the
  bodies are shared by other components or are library code. This packet does not decide it.
- Three more windows with a wrong name, 0x18277e0, 0x2fac0c0 and 0x47ff820 (`DelayedActionId`, the source says `Cancel`), have no compiled body yet
  and stay open. No gate is changed.

## Reproduce

```sh
P=research/work-items/RE-010-i3912-action-wire-named-copies-relocations-final
python3 $P/rebuild.py --check --self-test
python3 $P/rebuild.py --texts
python3 -m unittest tests.test_action_wire_relocations_final_115
```

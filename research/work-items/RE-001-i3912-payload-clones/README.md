# RE-001 · #3912: derived Clone of the OrderAction and SetGlobalAction payloads

Issue #3912, component `action-wire`. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the node binary was not run.

## Result

The probe in `probe/` (rustc 1.95.0, ThinLTO, jemalloc, overflow checks) compiles both clones out of line. 4 newly
registered windows, 2,157 B; `offline.log` holds the commands and their output.

| Function | #115 copies | Size | Outside relocation fields |
| --- | --- | ---: | --- |
| `<SetGlobalAction as Clone>::clone` | 0x3d1e300, 0x51fece0, 0x5b55cf0 | 534 B | 470 of 470 bytes equal |
| `<OrderAction as Clone>::clone` | 0x5b4aa60 | 555 B | 523 of 523 bytes equal |

Not matched: the two other `OrderAction::clone` copies 0x3d195f0 and 0x51f7d30 (519 B). They have the same
instructions except that our build keeps a drop flag on the stack for the `orders` buffer (`mov dword [rsp+0xc], 1`),
where they test the capacity register in the cleanup path; their frame is 0x58 against our 0x68. No type change
tried here removes the flag, so this is a codegen difference of their callers' units, not a type finding. They stay open.

## How the types were identified

Observed: `Action::clone` at 0x3d17fc0 (also 0x51f5970, 0x5b3ea20) switches on `tag - 0x86` through a 92-entry
table, as the tag selector in `tools/action_tag_tables_115.py` does. Joining each arm with
`research/work-items/RE-010-action-serialize-tag-dispatch-115/variants.tsv` gives index 14 `Order` → 0x3d195f0
and index 25 `SetGlobal` → 0x3d1e300. The field types come from the traits harness of
[RE-010-i3912-action-traits-clone-debug](../RE-010-i3912-action-traits-clone-debug/README.md), whose own build
does not give either body. Two changes, each read from the target code:

- `SetGlobalAction.external_perp_pxs` is two wrapper levels around `L1Map<String, String>`
  (`UnvalidatedMap(UnvalidatedCollection(L1Map))`). One level gives 534 B with two stores swapped (139 of 141
  instructions equal); no wrapper gives 519 B. `L1Map` is the ring/tree enum of
  [RE-001-i3912-outcome-deploy-clone](../RE-001-i3912-outcome-deploy-clone/README.md); with its variants in the other
  order the clone is 544 B.
- `SubBuilder` (and the `User` and `Decibps` it holds) is `Copy`: #115 clones `OrderBuilderInfo.s` with one
  allocation and a `memcpy`, while the per-field loop over `orders` shows that `Order` is not `Copy`.

Inference: the one-byte enums, `Cloid` and `H160` are stand-ins of the right size; their clone is a move for any
such type.

## Replay

```sh
python3 research/work-items/RE-001-i3912-payload-clones/check.py --out <new directory>
python3 tools/run_tests.py --only tests/test_i3912_payload_clones.py
```

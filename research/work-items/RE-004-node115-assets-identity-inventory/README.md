# RE-004: caller-backed function inventory for assets, a candidate identity denominator (#3908)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis
only; the captured node was never executed. This packet adds no windows, credits no bytes and does not set
`total_function_windows`. It replaces the 87 address-proximity ("bracketed") rows of the
[mapped inventory](../RE-004-node115-assets-mapped-inventory/README.md) with owner-table rows and their direct callers.

## Method

`inventory.py` takes every function that the
[owner table](../RE-001-node115-function-owners/README.md) (`owners.tsv.gz`, Git LFS) gives to `component:assets`,
as `proved` or `lead`. For each lead it finds the direct callers by scanning `.text` for `E8 rel32` that targets
the lead's start, then disassembles the containing function and keeps only candidates that decode as a call
there. Every candidate in this run decoded (0 rejected). Each caller's owner comes from the same table. The
registry state comes from the checkout.

## Result (`offline.log`, `inventory.tsv`)

| Class | Open | Open bytes | Registered | Registered bytes |
| --- | --- | --- | --- | --- |
| proved (own type or own Location) | 19 | 155,038 | 373 | 503,248 |
| lead, every direct caller is assets | 108 | 167,616 | 142 | 80,785 |
| lead, callers mixed | 33 | 93,600 | 17 | 16,223 |
| lead, no direct caller | 48 | 86,703 | 63 | 27,962 |
| lead, no caller owned by assets | 183 | 460,702 | 246 | 134,590 |

In total there are 1,232 functions (1,726,467 B). Of the 373 registered proved rows, 351 are registered as assets.
The other 22 are serde and rmp-serde generics instantiated on assets types, registered as foundation (19) and
risk (3) with the `vendored-crates` dependency tag.

## Observations

- The proved set and the leads whose every direct caller is assets give 642 functions (906,687 B). Of these,
  515 are registered and 127 are open (322,654 B).
- 21 leads whose only direct callers are assets are registered under another first-party component without a
  dependency tag. The second command in `offline.log` lists them: orderbook 6, evm 3, exchange 3, foundation 4,
  action-dispatch 2, info-api 1, risk 1 and storage 1. Each needs an owner review before anyone moves it. Those
  registrations may rest on type evidence that the owner table does not have.
- 0x4473d10, a bracketed row of the mapped inventory, is proved risk in the owner table. This inventory leaves it out.

## Inferences

- "Lead, no caller owned by assets" (429 functions, 595,292 B) is weak ownership evidence. Those functions carry
  mostly assets Locations, which can be inlined, and only other components call them. They should not count toward
  the assets identity denominator until a type or Location proves the owner.
- A denominator for `total_function_windows` could be the 642 caller-backed functions plus whichever mixed and
  callerless leads a type check settles. The owner of the gate decides that. The gate stays open.

## Unknowns and limits

- Only direct `call rel32` edges are counted. Tail calls (`jmp`), calls through the GOT or vtables and
  inlined uses are missed, so "no direct caller" does not mean unreachable.
- The owner table is a snapshot from 2026-12-19. Owners proved after it are not reflected here.

## Reproduce

```
git lfs pull --include research/work-items/RE-001-node115-function-owners/owners.tsv.gz
python3 research/work-items/RE-004-node115-assets-identity-inventory/inventory.py
```

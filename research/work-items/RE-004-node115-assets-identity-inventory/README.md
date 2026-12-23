# RE-004: caller-backed function inventory for assets, a candidate identity denominator (#3908)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis
only; the captured node was never executed. This packet adds no windows, credits no bytes and does not set
`total_function_windows`. It replaces the 87 address-proximity ("bracketed") rows of the
[mapped inventory](../RE-004-node115-assets-mapped-inventory/README.md) with owner-table rows and their callers (direct and through the GOT).

## Method

`inventory.py` takes every function that the
[owner table](../RE-001-node115-function-owners/README.md) (`owners.tsv.gz`, Git LFS) gives to `component:assets`,
as `proved` or `lead`. For each lead it finds callers by scanning `.text` for `E8 rel32` that targets the lead's
start, and for `FF 15` or `FF 25` (call or jmp) through a `.got` slot whose `R_X86_64_RELATIVE` value is the
lead's start. Many cross-unit calls in #115 go through the GOT. It then disassembles the containing function and
keeps only candidates that decode as a call, or as a jmp through RIP, at that address. Every candidate in this
run decoded (0 rejected). Each caller's owner comes from the same table. The
registry state comes from the checkout.

## Result (`offline.log`, `inventory.tsv`)

| Class | Open | Open bytes | Registered | Registered bytes |
| --- | --- | --- | --- | --- |
| proved (own type or own Location) | 19 | 155,038 | 373 | 503,248 |
| lead, every direct caller is a proved assets function | 2 | 990 | 28 | 22,047 |
| lead, every direct caller is assets, some only as leads | 114 | 179,322 | 121 | 63,736 |
| lead, callers mixed | 38 | 99,062 | 24 | 20,835 |
| lead, no direct or GOT caller | 3 | 3,356 | 36 | 10,089 |
| lead, no caller owned by assets | 214 | 525,239 | 260 | 143,505 |

In total there are 1,232 functions (1,726,467 B). Of the 373 registered proved rows, 351 are registered as assets.
The other 22 are serde and rmp-serde generics instantiated on assets types, registered as foundation (19) and
risk (3) with the `vendored-crates` dependency tag.

## Observations

- **Strong set:** the proved rows and the leads whose every direct caller is proved assets give 422 functions
  (681,323 B). Of these, 401 are registered and 21 are open (156,028 B). The open leads are 0x2271760, the serde
  newtype helper called by the SpotInfo writer 0x2925e40, and 0x2f18430.
- With the leads whose callers are only assets leads added, the total is 657 functions (924,381 B), 135 of them open
  (335,350 B). That evidence is circular: those callers are leads by inlined Location too.
- 21 leads whose direct callers are all assets are registered under another first-party component without a
  dependency tag. The last command in `offline.log` lists them. Every one of them has only lead callers, and the
  labels name orderbook trailing orders, exchange BOLE classes, EVM queries, archive storage, foundation L1Map
  collectors and similar. The owner table does not overturn those registrations, so they stay.
- 0x4473d10, a bracketed row of the mapped inventory, is proved risk in the owner table. This inventory leaves it out.

## Inferences

- "Lead, no caller owned by assets" (474 functions, 668,744 B) and "callers only assets leads" are weak ownership
  evidence. They should not count toward the assets identity denominator until a type or Location proves the owner.
- A denominator for `total_function_windows` could be the strong set of 422 functions plus whichever other leads a type
  check settles. The owner of the gate decides that. The gate stays open.

## Unknowns and limits

- Only `call rel32` edges and calls or jumps through the GOT are counted. Direct tail jumps (`E9`), vtables,
  closure pointers and inlined uses are missed, so "no direct or GOT caller" does not mean unreachable.
- Issue #3908 lists 0x3c10000 as an open-interest/price view. Its three callers are 0x241a3c0 (exchange) and two
  functions without an owner, 0x593be40 and 0x593cad0, so it is not shown to be assets. 0x366d200 has three callers,
  all assets leads.
- The owner table is a snapshot from 2026-12-19. Owners proved after it are not reflected here.

## Reproduce

```
git lfs pull --include research/work-items/RE-001-node115-function-owners/owners.tsv.gz
python3 research/work-items/RE-004-node115-assets-identity-inventory/inventory.py
```

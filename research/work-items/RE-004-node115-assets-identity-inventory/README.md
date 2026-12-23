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
| proved (own type or own Location) | 8 | 30,398 | 384 | 627,888 |
| lead, every direct caller is a proved assets function | 2 | 990 | 28 | 22,047 |
| lead, every direct caller is assets, some only as leads | 89 | 165,263 | 146 | 77,795 |
| lead, callers mixed | 33 | 91,295 | 29 | 28,602 |
| lead, no direct or GOT caller | 1 | 758 | 38 | 12,687 |
| lead, no caller owned by assets | 195 | 506,572 | 279 | 162,172 |

In total there are 1,232 functions (1,726,467 B). Of the 384 registered proved rows, 359 are registered as assets and 24 carry the `vendored-crates` dependency
tag (serde and rmp-serde generics on assets types: foundation 20, risk 3, assets 1). One, the exact copy 0x2c6f290 of
the assets window 0x55ff9e0, is registered as orderbook by the caller rule of RE-001-node115-exact-copy-registration;
its four direct callers are dex-registry, assets and exchange leads, so that owner is open (left unchanged here).

## Observations

- **Strong set:** the proved rows and the leads whose every direct caller is proved assets give 422 functions
  (681,323 B). Of these, 412 are registered and 10 are open (31,388 B); `summary.py` lists them. All ten are in
  other lanes part lists (vendored-crates, exchange, l1-shared, risk, foundation, evm) except 0x38d9ee0 (assets-p01).
  0x2271760 is the rmp-serde newtype helper called by the SpotInfo writer 0x2925e40.
- With the leads whose callers are only assets leads added, the total is 657 functions (924,381 B), 99 of them open
  (196,651 B). That evidence is circular: those callers are leads by inlined Location too.
- 22 leads whose direct callers are all assets are registered under another first-party component without a
  dependency tag. The next-to-last summary in `offline.log` lists them (0x23e6390, dex-registry, is new since the first run). Every one of them has only lead callers, and the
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
python3 research/work-items/RE-004-node115-assets-identity-inventory/summary.py
```

`offline.log` is the output of both commands (rerun 2026-12-23 on main 7d23605f72 plus this commit; the first run
used awk one-liners, now `summary.py`).

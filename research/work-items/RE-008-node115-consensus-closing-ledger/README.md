# RE-008: closing ledger of consensus in node #115: what is compared, what is missing

- Component: `consensus`. Issue: #3926. The identity gate stays false; no window, gate or denominator changes here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.
- Base: origin/main `90f415da69` plus RE-008-node115-block-bundle-check and RE-008-node115-timeout-chain-join (2026-12-25).
- Claim status: observation (addresses decoded from the ELF, looked up in the registry and in committed verdict tables).

**Question.** Besides the bodies, the identity gate needs call targets, relocation fields, referenced data and unwind
records. For the 816 functions that [the owned inventory](../RE-008-node115-consensus-owned-inventory/README.md) counts,
how many of each are compared?

| Evidence | Unit | Total | Done | Missing |
| --- | --- | ---: | ---: | ---: |
| Bodies | functions | 816 | 771 | 45 |
| Direct call and jump targets | distinct targets | 1,651 | 1,631 | 20 |
| Relocation fields of the windows | fields | 8,388 | 7,654 | 734 |
| Referenced objects (RIP-relative operands) | distinct addresses | 1,575 | 884 | 691 |
| Unwind records (FDE and exception table) | functions | 816 | 363 | 453 |

What "done" means, per row:

- **Bodies:** a window of the same extent, equal outside its relocation fields
  ([total.py](../RE-008-node115-consensus-owned-inventory/total.py)). 772 have a window; `0x25fbb90` is registered but not equal.
- **Call targets:** a node115 window of any component starts at the target (1,260), the target is a counted function (370), or it
  is an import stub (1). The [call-target closure](../RE-008-node115-consensus-call-target-closure/README.md) also takes `lea`
  addresses, which gives 1,701 targets and the same 20 without a window.
- **Relocation fields:** the committed records of the windows list 8,388 fields. The address each field holds in the node is
  done if it is the start of a window (`.text`), an import stub or slot, a `.got` slot that points at the start of a window, or
  inside a registered data window. 11 thread-local offsets are checked by `tools/byte_progress.py`.
- **Referenced objects:** the same rule for every RIP-relative memory operand (`lea` included), over all 816 functions.
- **Unwind records:** `equal` in one of the two bulk comparisons or their consensus supplement (343), or a window whose packet
  compares the unwind program and the exception table itself (20, by its boundary text).

| Missing, by section | Relocation fields | Referenced objects |
| --- | ---: | ---: |
| `.rodata` | 506 | 593 |
| `.data.rel.ro` | 107 | 75 |
| `.text` | 51 | 1 |
| `.data` | 50 | 6 |
| `.got` | 20 | 16 |

623 of the 772 windows have every field done, and 299 of those also have an unwind verdict. [functions.tsv](functions.tsv) has one row per
function, [data.tsv](data.tsv) one per referenced address, [summary.json](summary.json) all counts.

## Limits

- "Missing" means that no registry entry or verdict table shows it. Many packets resolve strings, jump tables and panic
  locations by content in their own records without registering a data window, and some lanes compare unwind records in
  formats that are not read here. The missing counts are therefore upper bounds.
- "Done" for a field or an object says that its destination is compared, not that the packet bound the symbol to it.
- Fields exist only for windows with a relocation list; 45 functions have no compared body, so their fields are not counted.
- Indirect calls and vtable slots are not call targets here.

## Check

```sh
python3 -B research/work-items/RE-008-node115-consensus-closing-ledger/ledger.py   # needs capstone
python3 -B tools/run_tests.py --only test_consensus_closing_ledger_115.py
```

The function set and the destinations must equal the stored tables. The other columns follow the registry; `--write` renews them.
Output: [offline.log](offline.log).

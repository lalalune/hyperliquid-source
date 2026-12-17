# RE-008: caller- and source-backed consensus function inventory

- **Component:** consensus (issue #3926). **Target:** node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data.
- **Claim status:** extents, source paths and references are observations. Ownership is an inference, stated per
  class. No gate changes. `total_function_windows` stays null, because 601 rows have no decided owner.

## Result

The set has 1,481 functions. [inventory.tsv](inventory.tsv) holds the 679 in the first two classes, which
`tools/catalogue.py` counts as consensus scope. [candidates.tsv](candidates.tsv) holds the other 802. The set starts from the consensus byte windows, the functions that
name a `node/src/consensus/*.rs` panic location, and two lists of leads ([leads.tsv](leads.tsv)). It then adds every
function whose callers are all in the set, until nothing changes.

| Class | Functions | Bytes | What the evidence shows |
| --- | ---: | ---: | --- |
| `registered` | 647 | 202,682 | compared window credited to consensus when the snapshot was written |
| `source-path` | 32 | 166,559 | names a consensus source file and no file of another l1, node or API module |
| `mixed-source` | 2 | 32,736 | `0x2af0660` and `0x2cbbbe0` name `consensus/server.rs` and `node/src/startup.rs` |
| `caller-only` | 373 | 251,464 | every caller is in the set; no source path |
| `library-instance` | 111 | 152,458 | as above, but names a library or vendored source file |
| `base-instance` | 16 | 16,057 | as above, but names a `base/src` file |
| `lead` | 226 | 123,051 | listed by address only; other callers or none |
| `lead-library` | 58 | 47,393 | same, names a library source file |
| `other-source` | 16 | 94,303 | names a source file of another component |

- **Likely consensus:** `source-path`, 32 functions. An inlined helper also leaves its path in the caller, so one
  path is strong but not complete proof.
- **Not consensus:** `other-source` belongs to the named file. `library-instance` and `base-instance` are generic
  code compiled for a consensus type; they belong to the defining crate.
  `lead-library` is probably library code too, with weaker evidence.
- **Undecided:** `caller-only`, `lead` and `mixed-source`, 601 functions, 407,251 bytes. [Component ownership](../RE-001-node115-fde-component-ownership/README.md)
  found one calling component right in only 168 of 1,677 cases, so `caller-only` is a work list, not a count.
- `registered` is credit, not proof of owner. [Owner corrections](../RE-008-node115-consensus-owner-corrections/README.md)
  moved 177 such windows out on the same day.

433 closure functions are missing from the earlier part list. The largest are `0x5a72eb0` (10,812 bytes) and
`0x25fbb90` (10,646), which both reference the `Msg` field names, and `0x2e07a00` (3,397).

## Limits

- A function reached only through a register or a table this scan does not see has no caller here. Tables are
  tied to the code that takes an address at most 0x200 bytes before the slot.
- Branch targets are matched by byte pattern against function starts, not by disassembly.
- The class depends on the registry at snapshot time ([registered.tsv](registered.tsv), [frontier.tsv](frontier.tsv)). The check
  reports later registrations and does not fail on them.

## Check

```sh
python3 -B research/work-items/RE-008-node115-consensus-owned-inventory/inventory.py --self-test
python3 -B research/work-items/RE-008-node115-consensus-owned-inventory/inventory.py --write   # new snapshot
python3 -B tools/run_tests.py --only test_consensus_owned_inventory_115.py
```

Needs numpy. Three altered inputs change the result: a dropped window, a window registered elsewhere and an
added outside caller. Output: [offline.log](offline.log).

## Next

Decide the 601 undecided rows from type evidence (field names, layouts, matched bodies). When none is left, the
decided rows give `total_function_windows`.

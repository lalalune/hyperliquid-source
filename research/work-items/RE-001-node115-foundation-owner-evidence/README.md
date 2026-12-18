# RE-001: what are the 3,300 uncompared functions allocated to foundation?

- Component: `foundation`. Issue: #3906.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for the references, inference for the owners. No gate, window or denominator changes.
  `total_function_windows` stays null.

The work allocation of 2026-12-17 gave foundation 3,300 functions (3,344,372 bytes) because their neighbours are
foundation windows. [functions.tsv](functions.tsv) records what each function itself references.

## Result

About a third of these functions have direct evidence of foundation code. Over half, by count, still have no owner.

| Class | Functions | Bytes | What it supports |
| --- | ---: | ---: | --- |
| `map-reader` | 929 | 757,326 | Loads `duplicate key`, the error text of the `base` map visitor: foundation |
| `base-location` | 109 | 169,373 | All first-party Locations are in `base/src`: foundation, or a caller that inlined it |
| `named-type` | 275 | 807,521 | Derived decoder of a named type; the type's owner owns it |
| `other-location` | 21 | 51,951 | Has a Location of another component: 14 of one, 7 of several |
| `family` | 130 | 49,484 | Same instructions as reviewed windows of one owner, immediates and displacements masked |
| `family-conflict` | 79 | 13,780 | Same, but the reviewed windows have different owners |
| `library-location` | 593 | 980,182 | Only library Locations. First-party code that inlines a library looks the same |
| `open` | 1,164 | 514,755 | None of the above |

| Owner | Functions | Bytes |
| --- | ---: | ---: |
| foundation, from the function's own references | 1,038 | 926,699 |
| foundation, from reviewed windows of the same type or family | 70 | 141,513 |
| one other component | 202 | 585,556 |
| several candidates | 54 | 86,615 |
| dependency | 66 | 16,188 |
| unknown | 1,870 | 1,587,801 |

So between 1,038 and 3,032 of the 3,300 belong to foundation. The upper figure leaves out the functions assigned to
one other component or to a dependency. This covers the allocated list only: foundation code may also sit in lists
given to other components.

## How far to trust the owners

- **Map readers.** 1,155 reviewed windows load the same text: 1,129 are registered as foundation and 26 as
  action-wire. The 26 are labelled `Deserialize for Visitor` or `Direct Action payload decoder`. They need a check:
  either their label is wrong or this rule has exceptions.
- **Named types.** The owner comes from reviewed first-party decoders of the same type, not from the type's source
  file. 34 functions have no such window, and for 47 the windows name two components.
- **Family.** Tested on 111,899 reviewed whole-function windows, ignoring copies that differ only in relocated fields:

| Reviewed windows | No family | Conflict | Same owner | Wrong owner, same side | Wrong side |
| --- | ---: | ---: | ---: | ---: | ---: |
| first-party | 11,925 | 1,876 | 2,721 | 243 | 265 |
| dependency | 47,587 | 5,765 | 40,911 | 436 | 170 |

"Side" means first-party or dependency. When the rule gives one answer, it is right for 84% of first-party windows and
99% of dependency windows. Reviewed windows are not a random sample, so the rate here may differ.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-foundation-owner-evidence/inventory.py
python3 -m unittest tests.test_foundation_owner_evidence_115
```

Needs Capstone 5.0.7. The default run rechecks every extent, shape and target-derived class, and six corrupted rows
must be rejected ([offline.log](offline.log)). Owners that come from the registry are a snapshot and are not
rechecked; `--write` refreshes them.

## Next

The `library-location` and `open` classes hold 1,757 functions and 1,494,937 bytes. They need evidence from callers
that are already identified and from vtable neighbours before a foundation denominator can be recorded.

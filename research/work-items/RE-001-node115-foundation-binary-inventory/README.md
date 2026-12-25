# RE-001: function list of component foundation, decided from the binary (node #115)

- Component: foundation (issue #3906). Question: which functions of node #115 belong to foundation, whichever window the registry has for them, and how far is each from the bar of `RE-015-node115-constants-denominator` (window, unwind record, data objects, call targets)?
- Target: node #115 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node is read as data and never run.
- Registry used for the comparison: main at `07389d17ac`.
- This packet moves no window and changes no gate.

## Result

10,804 candidates have a written decision (`inventory.tsv`). 5,247 of them are owned, 4,302,998 bytes.

| Layer | Functions | Bytes | What it rests on |
|---|---:|---:|---|
| `binary` | 3,548 | 2,984,326 | a base Location, the base part of `.text`, the `duplicate key` text, a type name, or a hand decision with conditions |
| `twin` | 70 | 10,677 | at least 20 instructions, equal to a function of the first layer when numbers are left out |
| `main` | 1,629 | 1,307,995 | only the owner on main. No rule finds these functions. They have no name, type or first-party Location |

**The `main` layer is not proved here.** Its labels say mostly L1Map and other ordered-map code (about 1,340 functions), then line writers. A label comes from the packet that matched the function and is not binary evidence.

| Against the registry | Functions | Bytes | List |
|---|---:|---:|---|
| owned, exact or relocation-qualified window | 5,209 | 4,187,705 | `inventory.tsv` |
| owned, no window | 38 | 115,293 | `open.tsv` |
| owned, window that does not match | 0 | 0 | |
| owned, registered under another component | 51 | 62,756 | `moves.tsv` |
| owned, registered under foundation with a dependency tag | 20 | 18,093 | `moves.tsv` |
| registered under foundation without a tag | 6,562 | 4,877,728 | |
| of these: another component | 360 | 465,889 | `moves.tsv` |
| of these: library | 870 | 163,533 | `inventory.tsv` |
| of these: undecided | 194 | 141,450 | `inventory.tsv` |

Nine of the 38 functions without a window are map visitors that no earlier list has: `0x4700820 0x4701c90 0x470f750 0x596c600 0x5970900 0x5973d20 0x5981140 0x59835f0 0x5987bc0`. `0x2cfddf0` and `0x15d86b0` are new too. `0x1568de0` (build_mode.rs) had a window that did not match; main has none now.

## The rest of the bar, for the 5,247 owned functions

| Part | Done | Open |
|---|---|---|
| Unwind record (`unwind.tsv`) | 4,514 equal | 8 differ in padding only; 725 have no verdict (38 of them have no window). None is recorded as different |
| `.rodata` addresses (`data.tsv`) | 922 of 1,361 in a data window | 439, used by 388 functions |
| `.data.rel.ro` addresses | 950 of 1,043 | 93, used by 77 functions |
| `.data` addresses | 16 of 75 | 59, used by 41 functions |
| Functions called or jumped to (`calls.tsv`) | 10,828 of 10,909 have a matching window | 80 have none; `0x298e150` has a window that does not match |
| Functions only taken by address | all 169 | 0 |

A further 2,980 calls go through a pointer and have no fixed target. "In a data window" means that a registered window holds the address. It does not mean that the reference was compared.

## Rules, in order

1. `by-hand`: `decisions.tsv`, 176 rows. Each states its reason. The conditions in the last column (callers, callees, neighbours, Locations, names) are tested in the binary. Most reasons are quoted from `RE-001-node115-open-lead-rulings`; 26 are functions that `RE-001-node115-staking-binary-inventory` gives up; 42 are claims of action-wire, bridge and fees.
2. `derive-text`: a serde text names a type. `spec.py` lists the types of foundation and the types that look like it, with reasons.
3. `base-location` and `base-block`: the linker put the base crate at `0x14c2a40..0x15ed954`. All first-party Locations there are base/src files. A dependency row in it is library.
4. `map-visitor`: the function raises `duplicate key`.
5. Outside that part, base Locations count for functions registered under foundation. Under another owner they travel: `#[track_caller]` and inlining put a base line into the caller, so the owner stays.
6. `type-name`: a function of at most 64 bytes that passes a type name.
7. `drop-glue`: library, as `RE-001-node115-function-owners` files it.
8. `reached-type`: a field reader without a name goes to the owner of the types that every way up the callers meets first. Otherwise it is undecided.
9. `same-instructions`, then `owner-on-main`.
10. A function without a window that calls, is called by or stands next to an owned one is decided too: 219 other components, 96 library, 274 undecided.

## Questions that change the count

- **Drop glue.** 865 functions, 157,643 bytes, are registered under foundation without a tag and are held out by rule 7. All have matching windows. `RE-001-node115-map-drop-owners` discusses 630 of them. If they count, foundation has 6,112 functions.
- **Map generics filed elsewhere.** 486 functions, 218,243 bytes, are registered under other components and their label names an ordered map of base. The owner stays, because the function itself shows nothing. The staking inventory gave such functions to foundation, and those 26 are counted here.
- **Base code filed by use.** 76 functions, 47,307 bytes, in the base part of `.text` are registered under other components and hold no Location. The issue's path rule (`base/*`) would give them to foundation. They keep their owner here.
- **Split types.** `Ignore`, `BugAlertAck` and `SignedIndexedUpload` count here; 10 of the proposed moves from node-runtime rest on that. The release metadata types (`HotfixArgs`, `VisorMetadata` and others) are undecided.
- **`base/src/cid.rs`.** `0x154d390` and `0x155cd10` cite only this file, but `RE-011-node115-bridge-closure` counts them for bridge.

## Limits

- An owner is a decision about the project's components. The binary does not record one.
- `reached-type` stops at the first named type on each way up. A generic instance shared by an unnamed type would look the same.
- The 274 undecided functions without a window are 1,557,396 bytes. Most are application code that calls the maps of base.
- `measure.py` takes unwind verdicts from the committed ledgers through `tools/unwind_registry.py`. "No verdict" means that nobody compared the record.
- The registry changes daily. `inventory.py --live` prints the difference.

## Reproduce

From the repository root, Python 3.12 with capstone. The first run decodes the whole node (about one minute) and keeps the result in ignored `work/foundation-binary-inventory/`.

```
python3 -B research/work-items/RE-001-node115-foundation-binary-inventory/inventory.py --check
python3 -B research/work-items/RE-001-node115-foundation-binary-inventory/measure.py --check
python3 -B tools/run_tests.py --only tests/test_foundation_binary_inventory_115.py
```

`offline.log` is the output of both checks. Nine corruption controls each change one input and must change the answer. `scan.py` is the scan of the staking inventory; `features.py` and `measure.py` are adapted from it. The rules in `inventory.py` are new. All of it is MIT.

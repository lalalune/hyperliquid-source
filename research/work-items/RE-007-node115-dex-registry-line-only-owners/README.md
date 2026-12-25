# Owners of the 54 functions whose only first-party line is in `l1/src/dex_registry`

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never run. State of main: `5fbb3a8ae5`. No builds. Nothing registered or proposed for registered functions.

**None of the 54 goes to dex-registry, and the dex-registry total does not change.** In all 54 the line comes from a small inlined accessor.

| Decision by the published rules | Functions | Bytes |
| --- | ---: | ---: |
| orderbook (R4, probable): `0x23ea310` `0x58fc770` `0x5900070` | 3 | 22,085 |
| registered since the earlier check, owner on main stays (R7, weak): orderbook 5, info-api 1 | 6 | 13,510 |
| undecided (R7) | 45 | 146,065 |

`table.tsv` has one row per function: sites with line and column, callers, owner in the inventory, decision, rule, lead, evidence. The 54 are 24 families (copies for different state layouts).

## The list

On `5fbb3a8ae5` 108 unregistered functions (578,387 B) hold a `dex_registry` line and are given to their callers' component by the function
inventory; 48 of them (168,150 B) have no other first-party line. A second, separately written scan gives the same 108 and 48.

The table keeps 54 because six more were still unregistered when the question was raised (115 and 54 at that time, `list-115.tsv`). Two things about
that older list are not settled. It leaves out `0x2c69d40`, `0x55f5e90` and `0x55f6790`, which were unregistered at some earlier commits and are
registered under exchange now (`sel.py` holds the older names as a fixed list). And its byte sum, 181,660, is 748 more than the first count of the
same 54 functions gave. Neither changes a decision or the list of today.

## Why the line is not the function's own

Observed at all 87 sites in the 54: an index is checked against the length of the per-DEX vector (0x510-byte rows, or 0x200-byte rows for `perp_dex.rs`), and the failure branch calls `Result::unwrap` failure (`0x1680c30`) with the line as Location. At 78 sites error 0x156 is built right next to the check; at the other nine the compiler moved it out of the window looked at.

| Line | Functions in the node that hold it |
| --- | ---: |
| `clearinghouses.rs:11:29` | 267 |
| `clearinghouses.rs:17:33` | 98 |
| `perp_dex.rs:29:29` | 32 |
| `perp_dex.rs:34:33` | 61 |

All four are in `travelling-lines.tsv` of the ownership rules with these same counts, so R5a does not apply. The only `dex_registry` line that stays at home, `dex_registry.rs:37:48`, is in none of the 54.

## The three decided functions

Observed: all six callers pass `books row[+8] + index * 0x120` as the first argument after the return slot, after the check that fails at `l1/src/books.rs:19`. The body passes that pointer unchanged to the matching loop, whose own lines are `l1/src/book/book/impl_insert_order.rs`.
Inferred: the receiver is `Book`, which is orderbook by its own file. `effects.tsv` has these three as undecided, without looking at the receiver. The other 51 answers agree with it.

## What stays open

- Most of the 45 take the whole exchange state as an argument and show no type name, key set or home line. The rules leave such handlers undecided.
- The owners in the function inventory follow from callers. Rule R6 makes callers a lead only, so none of them is confirmed here.
- **Twelve functions (47,138 B) have a dex-registry lead**: the deploy steps `0x2c425d0` `0x2c43530` `0x2c44c50` `0x2c4d2f0` and their copies. They write DEX records or call registered DEX writers, but their only callers have the lead exchange, by place only. The inventory gives them to assets, from an older lead of those callers.
- `0x55788e0` and `0x557ac40`: a published review says action-dispatch, the counterpart `0x2c343b0` has an exchange line.
- `0x5a18b30` (orderbook) and `0x2d331a0` (foundation) have the same masked code but different owners on main. Noted only.

## Effect on the dex-registry total

- Pinned total 622. A rerun of the inventory on this checkout gives 621 (620 registered and `0x4469de0`), because of registrations by others (`inventory-live.log`).
- These decisions add 0 and remove 0. If someone later gives all twelve leads to dex-registry, it would be 633.
- Of the other 61 functions in the 115, 42 also hold only travelling lines. They were not read here.
- 38 more unregistered functions (308,524 B) load a `dex_registry` line and are not candidates of the inventory at all. Three of them, `0x2bdf8f0` `0x54a9c70` `0x54b66b0`, hold the home line `dex_registry.rs:37` together with exchange lines. They were not decided here.

## Limits

- Every family was read through its arguments, callees, texts, guarded sites and callers, with the code around the deciding points. The long bodies were not read instruction by instruction.
- Argument tracking (`args.py`) is linear and ignores control flow. The receiver of the three orderbook functions was checked separately at each caller.
- What an action or function does is partly taken from published packets and registry labels. That is used for the description and the lead, never for a decision.

## Check

`python3 -B research/work-items/RE-007-node115-dex-registry-line-only-owners/verify.py`

It reads the node and checks, for each row, the size, that every listed instruction loads a listed line, that every line is in
`travelling-lines.tsv`, and for the three orderbook rows that each caller calls the function and that it calls the matching loop. It does not repeat the
reading behind a decision. An independent check derived the list, all 87 sites and the receiver at the six callers with its own code.

`scripts/` holds the scripts that made the tables (`scan.py`, then `table.py`; `place.py` prints rule R5). Python 3 with capstone 5.0.7.

- Change types: non-ui
- Test results: [offline log](offline.log)
- Proof of change: [table](table.tsv)
- Runtime logs: static reading only; no node execution.

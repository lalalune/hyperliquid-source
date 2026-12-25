# RE-002-node115-library-residual-dispositions: what each still uncompared library function is

Issue #11390, items "Separate first-party owners from library code" and "or has a written reason". Target node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Claim status: ownership and kind are inferences from the evidence each row names; extents, digests, callers, slots and
Locations are observations. This packet registers, moves and withdraws no window and requests no gate.

## Question

The owner table ([RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md)) assigns 34,065 functions
to the Rust sysroot. Most are compared. For the ones that no registered window overlaps: is the function
library code at all, whose is it, and why is it not matched?

## Result

172 functions, 339,132 bytes, all with a row (from [offline.log](offline.log)):

| Role | Functions | Bytes |
|---|---:|---:|
| library instance (core, alloc, std) | 52 | 59,925 |
| drop glue | 8 | 5,224 |
| vendored crate code | 15 | 20,227 |
| first-party code that inlines library code | 84 | 239,473 |
| undecided | 13 | 14,283 |

First-party rows by proposed component (bytes): exchange 11 (74,391), evm 5 (30,022), evm-rpc 5 (20,069), abci 13 (20,051),
action-dispatch 10 (19,847), info-api 7 (11,218), risk 5 (10,344), assets 2 (8,604), dex-registry 5 (8,549),
orderbook 6 (8,142), consensus 4 (6,248), action-wire 1 (6,219), bridge 1 (6,032), node-runtime 3 (4,021),
foundation 3 (3,779), l1-shared 1 (909), fees 1 (755), storage 1 (273).

- **library**: a core, alloc or std body compiled for this binary. The component is the one that uses it.
- **glue**: compiler-made `drop_in_place`, tagged rust-core as in the registry.
- **vendored**: code of a published crate (rayon, indexmap, alloy, revm, reth, clap, lru).
- **first-party**: node code. The owner table lists it as sysroot because the only panic Locations in it come from
  inlined library code, or because its callers were unassigned. They would be registered under a component without a
  dependency tag, and are not part of the core, alloc, std and compiler-builtins total.
- **undecided**: the evidence does not separate node code from a library instance. The row names what would settle it.

So 71% of the remaining bytes are inferred to be node code, not library code. compiler-builtins has no open function.

## How far to trust it

The first version had 199 rows at `e23637e7aa`. Others have since registered 23 of those functions without this ledger, and
[holdout.tsv](holdout.tsv) compares the two:

| Question | Agrees |
|---|---:|
| library or vendored code against node code (dependency tag or none) | 20 of 23 |
| exact dependency tag | 18 of 23 |
| component | 15 of 23 |
| tag and component | 12 of 23 |

So the kind is a usable lead, and the component is only a **proposal**: part of the difference is convention (shared
collectors are registered under foundation, three drops without a tag), but three first-party rows went to another
component. A first-party row needs its own evidence before a window is registered under the component named here.

## Files

- [holdout.tsv](holdout.tsv): the 23 rows above, as written first and as registered later by others.
- [dispositions.tsv](dispositions.tsv): one row per function. `role`, `owner`, `dependency`, `basis` (kind of evidence:
  caller, callee, slot, location, string, shape of the body, or an earlier packet), `what`, `packet`,
  `packet_names_it` (no: the packet covers the caller or a sibling, not this address) and `open_because`.
- [facts.tsv](facts.tsv): the same functions as read from the binary: frame size, SHA-256 of the body, owner-table
  entry, direct callers, relocated data slots, other frames with equal code outside operands, library and crate
  Locations, direct calls with counts.
- [verify.py](verify.py): recomputes facts.tsv, and rejects a missing or second row, an unknown component, a role with
  the wrong dependency, an empty reason, a basis with no such evidence in the binary, and a wrong `packet_names_it`.

`equal_bodies` is useful for the next matches: one matched body settles every frame in its group.

## Limits

- Callers are direct calls, jumps and calls through GOT slots. A function reached only through a vtable has a slot.
- Byte counts quoted in `open_because` come from the packet in the row and were not rebuilt here.
- The owner table is itself inferred. A sysroot function that it assigns to a component by mistake is not listed here.
- The list is the open set at the base commit of this change. `verify.py --open` prints which rows were registered
  since and fails if a library-owned function is open without a row.

## Reproduce

Python 3 with capstone 5.0.7 and the target at `artifacts/node/115/hl-node`; the binary is read as data.

```sh
d=research/work-items/RE-002-node115-library-residual-dispositions
python3 -B $d/verify.py                        # seconds
python3 -B $d/verify.py --callers              # decodes all of .text once
python3 -B $d/verify.py --open                 # needs owners.tsv.gz from Git LFS
python3 tools/run_tests.py --only test_library_residual_dispositions_115.py
```

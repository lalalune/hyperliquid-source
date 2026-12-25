# RE-009 #3910 · Which functions the storage count covers

- Component: `storage`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read for function extents, never run.
- Claim: observation over committed inventories and the registry at fd0f068803. No count, owner or gate changes.

## Question

`total_function_windows` is 135, from
[the function inventory](../RE-009-i3910-storage-function-inventory/README.md). The
[mapped inventory](../RE-009-node115-storage-mapped-inventory/README.md) has 176 functions. Which differ, and does 135
still match the registry?

## Result

[reconcile.py](reconcile.py) gives each function one row in [reconcile.tsv](reconcile.tsv). Every extent is a complete
FDE.

| Functions | Bytes | Reason |
| ---: | ---: | --- |
| 91 | 72,992 | in both |
| 54 | 42,781 | counted only: registered to storage |
| 72 | 48,296 | mapped only: registered to another component |
| 13 | 6,669 | mapped only: registered as library code |

**The denominator is 145 and it closes.** The function inventory, the first-party `storage` windows of the registry and the
rows of [the identity ledger](../RE-009-node115-storage-4of4-dec24-identity-ledger/) are the same 145 functions, 115,773
bytes, and `total_function_windows` in `research/progress.json` is 145. No mapped function is unregistered any more.
`scope.py` checks the first two against each other for every function, the test the third and the fourth.

It is a lower bound, as the inventory says. 0x51eb190 (1,625 bytes) is matched by now and registered under storage as
`rust-alloc`, so it is not counted. Its five siblings with other closures are counted.

This is a statement about the count. Whether each owner is right is decided by the packets that assigned it.

## Earlier reading

The rest of this section is the original reading at fd0f068803, when the count was 135.

| Functions | Bytes | Reason |
| ---: | ---: | --- |
| 84 | 66,607 | in both |
| 49 | 40,272 | counted only: registered to storage |
| 2 | 1,586 | counted only: an inventory rule, not registered |
| 70 | 46,106 | mapped only: registered to another component |
| 10 | 4,198 | mapped only: registered as library code |
| 12 | 11,046 | mapped only: not registered |

**135 agrees with the registry**: all 131 first-party storage windows are counted, and the other four are the callees
that the inventory adds by rule. The larger mapped count is not a larger scope: 80 of its 92 extra functions are
registered to other components or as library code.

It stays a lower bound, as the inventory says. The owner table gives eight of the 12 unregistered functions to storage
without proof. The inventory lists all eight as leads that none of its rules admits.

## Reproduce

    p=research/work-items/RE-009-node115-storage-4of4-dec24-scope-reconciliation
    python3 -B $p/reconcile.py          # seconds
    python3 -B $p/reconcile.py --live   # also compares the pinned owners with the live registry

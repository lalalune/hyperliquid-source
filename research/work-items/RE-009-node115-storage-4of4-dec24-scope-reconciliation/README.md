# RE-009 #3910 · Which functions the storage count covers

- Component: `storage`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read for function extents, never run.
- The historical [run at fd0f068803](offline.log) counted 135 functions. This refresh
  uses [the new inventory](../RE-009-i3910-storage-function-inventory/README.md)
  on top of bf3b3bd550. No gate change.

## Comparison

The [mapped inventory](../RE-009-node115-storage-mapped-inventory/README.md)
lists 176 functions. The caller and Location rules count 142. Both inventories
are lower bounds under different ownership rules. Each row in
[reconcile.tsv](reconcile.tsv) spans a complete #115 FDE.

| Membership | Functions | Bytes |
| --- | ---: | ---: |
| Present in both | 88 | 72,014 |
| Counted only, registered to Storage | 54 | 42,781 |
| Mapped only, library code | 16 | 7,647 |
| Mapped only, registered elsewhere | 72 | 48,296 |

The [live comparison](current.log) accounts for every first-party registration.
All functions in the older mapped list have registrations. The
[archive writer](../RE-009-i3910-archive-private-placement/README.md)
at 0x5828a30 now has its own comparison. The 61-byte formatter at 0x5a2ee00
has a [consensus caller](../RE-009-i3910-ip-ownership/README.md).

## Reproduce

    p=research/work-items/RE-009-node115-storage-4of4-dec24-scope-reconciliation
    python3 -B $p/reconcile.py
    python3 -B $p/reconcile.py --live

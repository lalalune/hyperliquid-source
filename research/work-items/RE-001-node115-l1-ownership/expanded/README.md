# RE-001 #3929 · Eight L1 inventories after the two nested paths

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Registry snapshot `2d65fbbc2e27abef5b81df19bac953bd982b7eb6` plus the
packet comparisons described below. ELF virtual addresses, exclusive ends.

## Provisional allocations

| Component | Proposed | Raw | Relocation only | Unequal | Uncompared | Shapes |
|---|---:|---:|---:|---:|---:|---:|
| action-wire | 3215 | 564 | 2631 | 0 | 20 | 1280 |
| action-dispatch | 698 | 48 | 521 | 0 | 129 | 463 |
| exchange | 455 | 212 | 235 | 0 | 8 | 194 |
| orderbook | 629 | 226 | 399 | 0 | 4 | 239 |
| risk | 683 | 363 | 307 | 5 | 8 | 306 |
| assets | 480 | 111 | 363 | 0 | 6 | 251 |
| fees | 258 | 80 | 176 | 2 | 0 | 146 |
| vaults | 226 | 126 | 99 | 0 | 1 | 100 |

These are proposed working counts. All eight full-scope denominators
remain unresolved. Of 6,644 disjoint extents, 6,468 have candidate
comparisons including seven unequal lengths. The 2,860 shapes group
similar bodies for review only. A unique VA counts once regardless of
call sites, duplicate claims or alternative candidates.

## Evidence and inference

[Members](members.tsv) joins the [parent](../README.md) allocations with
complete first-party catalogue FDEs, validating endpoints, body hashes
and conflicts. The new snapshot adds 148 distinct roots and now covers
seven former open router entries. Two further roots come from following
typed paths through dependency code. The [formatter](../pair/README.md)
crosses 0x23209b0 to 0x25eacf0. The [fee record](../nested/README.md)
at 0x30673b0 calls through 0x451b950 to 0x31d8560. Both intermediate
functions remain separate dependencies. Five packet comparisons beyond
the snapshot include these two roots, the FeeTrial mismatch, 0x36a5440
and 0x51ad190. See the separate registry and packet columns. The latter
includes unregistered evidence.

Recompute direct branches, RIP addresses, relocated pointers and possible
vtable edges across all 135,313 .text FDEs. The xref column gives one
incoming or outgoing witness, preferring the same owner. It uses the
parent's edge codes and hexadecimal VAs. The shape representative is
the first in component order after the parent's rel32 and RIP disp32
normalization. [Summary](summary.json) separates branch reach from
additional pointer reach and table-tail sensitivity. Across all eight,
5,137 other distinct FDEs remain reachable including uncertain tails.
Walks stop at assigned roots and dependencies. Exclusive reach and
pointer adjacency confer no ownership. Inlining, catalogue placements,
generic attribution, dynamic dispatch and non-FDE bodies remain open.
Next resolve the 129 open action-dispatch members against router targets.

## Replay

From repository root with the snapshot in local Git history, Python
3.12.3, pyelftools 0.33 and Capstone 5.0.7 on Linux x86-64.

```sh
p=research/work-items/RE-001-node115-l1-ownership/expanded
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
make reproduce
```

Run the four companion replays for source bodies, raw operands and
mutation controls. The allocation replay checks both nested paths, rejects
owners conflicting with the snapshot or duplicate packet comparisons,
and requires each expansion to contain the preceding reach set.

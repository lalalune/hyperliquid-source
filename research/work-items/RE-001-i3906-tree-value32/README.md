# Key placement across five equal-length B-tree searches

RE-001 / #3906, Linux x86-64 node 115, foundation, rust-alloc.
The owner table leaves 0x35bf930 unresolved. The duration search in
RE-015-spot-mark-callers-115 and RE-007-risk-oracle-tracker-remove
already compare it. The latter registers removal only. This packet
checks how value width affects both key paths before registering
the remaining search. The two-case key follows
RE-002-node115-btree-search-keys and RE-004-i3908-set-search.

| Value words | Exact FDE | Key base | Length | Child base |
| --- | --- | --- | --- | --- |
| 0 | 0x1d66a60 | 0 | 186 | 192 |
| 1 | 0x1d65bc0 | 0 | 274 | 280 |
| 4 | 0x35bf930 | 352 | 538 | 544 |
| 5 | 0x1d665c0 | 0 | 626 | 632 |
| 7 | 0x35bf030 | 0 | 802 | 808 |

All five bodies are 338 bytes. Each additional word advances the
length and child base by 88 bytes for eleven slots. Only the four-word
build places keys after 352 bytes of values. The first path reads
key offsets 0, 8 and 1, the second reads 0 and 1. Larger displacements
change instruction boundaries and padding. The five-word control
differs at 87 bytes, the other three controls at 91 each.

The removal call at 0x3902299 checks the returned tag against one.
The entry call at 0x3cc869f tests the tag against zero. Both reach the
same search. Read-only and mutable compiler specializations coincide
at each width. Neither borrow mode nor application type is inferred.

Only 0x35bf930 counts. All 338 bytes match without relocations.
The verifier checks 21 internal jumps, all 338 byte mutations and
the four existing sibling records. Run from repository root with Rust
1.95.0, Linux x86-64 target, Capstone and indexed inputs.

    python3 research/work-items/RE-001-i3906-tree-value32/verify.py
    PYTHONPATH=tests python3 -m unittest test_tree_value32_115

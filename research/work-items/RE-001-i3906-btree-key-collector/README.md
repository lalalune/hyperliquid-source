# RE-001 / #3906 — Does the collector identify the key width?

Foundation / rust-alloc, Linux x86-64 node #115, base 3b0a9ae6b0.
ELF virtual addresses. Target SHA-256 in records.json. This reduces
RE-004-account-selector-115 to the collection and iterator interfaces,
substituting the allocator from RE-001-i3906-nested-row32. The earlier
selector registered only its parent. The iterator is already registered
separately. This packet adds only 0x3dbd970..0x3dbda72.

The unplaced collector is byte-identical across all three builds. It
allocates eight bytes per reference. Four direct calls at 0x446c3fa,
0x4479aaf, 0x4479b67 and 0x44dceb5 supply stack iterators at +1072,
+8, +8 and +24 respectively. The call field at +164 selects the exact
iterator symbol from each build. Resolving that transfer to 0x37c5980
distinguishes the candidate layouts.

| Key bytes | Collector bytes | Iterator bytes | Iterator comparison |
| --- | --- | --- | --- |
| 16 | 258 | 545 | length differs |
| 20 | 258 | 534 | all outside relocations equal |
| 24 | 258 | 534 | 50 differences outside relocations |

For the 20-byte candidate the verifier also checks all four iterator
destinations and their dynamic addends. This distinguishes the tested
widths without establishing nominal key types or caller semantics.
The collector matches 234 bytes directly, including all bytes outside
the six fields. One bit flip per position breaks comparison or changes
a destination. The two callers outside the selector remain separate
reconstruction targets.

From the root with Python 3.11+, Capstone 5, indexed node115 and Rust
1.95.0 with x86_64-unknown-linux-gnu run

    python3 research/work-items/RE-001-i3906-btree-key-collector/verify.py
    PYTHONPATH=tests python3 -m unittest test_btree_key_collector_115

Only saved ThinLTO object sections are examined. Neither executable runs.

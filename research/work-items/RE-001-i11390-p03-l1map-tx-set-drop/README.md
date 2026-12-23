# RE-001-i11390-p03-l1map-tx-set-drop: record drop 0x24ac510 matches outside relocations

Issue #11390 (rust-core lane p03). Target node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result (from `offline.log`)

One window, `0x24ac510..0x24ac688`, 376 bytes, 332 raw-equal, newly registered (component foundation, dependency
rust-core). It is a complete #115 `.eh_frame` FDE equal to the rebuilt body outside the 4-byte relocation fields;
`packet.py --verify` checks each field destination and rejects 332 one-bit changes; a fresh rebuild gives the same body.
Control: the same source at codegen-units 2 gives 686 bytes.

## Observed, inferred, open

Observed: the record has a word at +0 without drop, an L1Map at +8 and a B-tree at +0x28. The L1Map large form calls
`0x24758e0` on +0x10; the small form (ring of 40-byte rows) drops both ring slices with `0x24abbb0` and frees
`cap * 40` bytes. The B-tree at +0x28 is walked with `dying_next` `0x2447f90`, which frees 0xe8-byte leaves and
0x148-byte internal nodes: 20-byte keys, no values. `0x24758e0` (the large-form drop, 270 bytes, not matched here:
252 bytes in this build) walks 16-byte values, calling `0x2cdacc0` on each and then releasing an `Arc` at +0.

Inferred: the record is `{ u64, L1Map<K24, Tx>, BTreeSet<[u8; 20]> }` with Tx a 16-byte handle (an `Arc` plus one
word) whose `Drop` impl is `0x2cdacc0`. Field and key types are layout equivalents; the record is not named. The only
rel32 caller is `0x2504559` (not registered).

## Build

Rust 1.95.0, `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, tikv-jemallocator 0.6.0 (vendored paths),
`-Csave-temps`, `codegen-units = 4` and a `rows_set` B-tree user; both are build devices, not claims about the node
build. Relocation fields are decoded from #115 and checked against the names in the object.

```
sh research/work-items/RE-001-i11390-p03-l1map-tx-set-drop/rebuild.sh NEW_TARGET_DIR
python3 tools/run_tests.py --only tests/test_i11390_p03_l1map_tx_set_drop_115.py
```

# RE-001-i11390-p03-l1map-debug-map-rows: DebugMap::entries over the L1Map iterator with 24- and 104-byte rows, 2 windows match outside relocations

Issue #11390 (rust-core lane p03, functions taken from the rust-core-p08 list). Target node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result (from `offline.log`)

Two windows, 948 bytes, 873 raw-equal, newly registered in `dep-rust-core-p03.json` (component foundation,
dependency rust-core), the same source as RE-001-i11390-p03-l1map-debug-map-entries with other row layouts:

| Window | Bytes | Raw-equal | Row (key, value offset) | Caller | Harness |
|---|---:|---:|---|---|---|
| `0x50ed9e0` | 474 | 436 | 24 bytes (8-byte key, value at +8) | `0x4d9a8d0` (328 B) | `harness-a` |
| `0x50ed260` | 474 | 437 | 104 bytes (24-byte key, value at +0x18) | `0x4d9a780` (325 B) | `harness-b` |

Each is a complete #115 `.eh_frame` FDE equal to the rebuilt `entries` outside the 4-byte relocation fields;
`packet.py --verify` decodes every field from #115, checks its destination and rejects 868 one-bit changes outside
the fields; a clean rebuild gives the same bodies. The key vtable, the PadAdapter vtable, two strings and the panic
Location are equal to the rebuilt data and the `DebugMap::key` and `panic_fmt` GOT slots to the rebuilt functions.
Recorded, not claimed: the btree `Iter::next` callees (`0x5135900`, `0x51354a0`) and the value formatters
(`0x4f0db20` `<&ChildPeerStatus as Debug>::fmt`, `0x53d50f0`) differ from these layout representatives.

## Observed, inferred, open

Observed: apart from the row stride and the value offset, the bodies are those of the 96-byte-row copies.
Inferred: `harness-a` uses `Key(u64)` and `Signature { r: u64, s: u64 }`, `harness-b` uses `Key([u64; 3])` and an
80-byte value; each crate is built at `codegen-units = 4` (6 and 5 units give 927 bytes, `next` inlined; logged).
The unit count is a build condition of the harness, not a claim about the node. `l1_map.rs` is the copy without the
inline hint on `Iter::next` from RE-001-i11390-p03-l1map-debug-map-entries (digests in `offline.log`).
Open: the real key and value types and the owner of the two 325/328-byte callers (attributed to foundation like the
other L1Map Debug formatters).

## Build

Rust 1.95.0, edition 2024, `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, `-Csave-temps`, std only;
both harnesses into one target directory. Compiled, never run.

```
sh research/work-items/RE-001-i11390-p03-l1map-debug-map-rows/rebuild.sh NEW_TARGET_DIR
python3 tools/run_tests.py --only tests/test_i11390_p03_l1map_debug_map_rows_115.py
```

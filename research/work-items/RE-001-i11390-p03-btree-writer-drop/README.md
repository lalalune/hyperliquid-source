# RE-001-i11390-p03-btree-writer-drop: the B-tree drop at 0x2476ae0 matches outside relocations

Issue #11390 (rust-core lane p03). Target node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result (from `offline.log`)

One window, `0x2476ae0..0x2476bd7`, 247 bytes, 219 raw-equal, newly registered (component consensus, dependency
rust-alloc). It is a complete #115 `.eh_frame` FDE, equal to the rebuilt body outside the 4-byte relocation fields;
`packet.py --verify` checks each field destination and rejects 219 one-bit changes; a fresh rebuild gives the same
body.

## Observed, inferred, open

Observed: `<BTreeMap as Drop>::drop` inlined into `drop_in_place`: a `dying_next` loop (`0x2448340`), for each value
at `node + 0xf0 * idx` a byte buffer freed with `sdallocx(ptr, cap, 0)` and a call of `0x2437900` on `value + 0x18`,
and a cleanup pad that drops the `DropGuard` (`0x2433e70`). `dying_next` frees 0xac8 bytes for internal nodes and
0xa68 for leaves, and keeps the parent pointer at +0xa50: 11 values of 0xf0 bytes and a 1-byte key without drop.
The only rel32 caller is `0x2de3ac0`, registered as a consensus drop.

Inferred: `0x2437900` is registered as the drop of the rolling record writer, so the value is a record of a name or
byte buffer plus a writer. The real key and value types are not named; the harness uses `u8` and
`V { name: Vec<u8>, w: W }` (`repr(C)`, W with an opaque drop). In this build `dying_next` is 958 bytes against 938
in #115 (a call target, not credited here).

## Build

Rust 1.95.0, `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, tikv-jemallocator 0.6.0 (vendored paths),
`-Csave-temps`, `codegen-units = 2` (codegen-units 1 gave the same instructions in an exploratory build, not logged).
Relocation fields are decoded from #115 and checked against the names in the object, not linked.

```
sh research/work-items/RE-001-i11390-p03-btree-writer-drop/rebuild.sh NEW_TARGET_DIR
python3 tools/run_tests.py --only tests/test_i11390_p03_btree_writer_drop_115.py
```

2026-12-23 owner fix (RE-002-node115-core-owner-corrections-4): the core::ptr::drop_in_place glue window(s) 0x2476ae0 are now tagged dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core). The other windows of this packet keep their tags. No extent, body, relocation, label or count changed.

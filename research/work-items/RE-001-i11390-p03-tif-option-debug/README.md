# RE-001-i11390-p03-tif-option-debug: `<Option<Tif> as Debug>::fmt` (2 x 326 B) matches outside relocations

Issue #11390 (rust-core lane p03). Target node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result (from `offline.log`)

| #115 window | Bytes | Raw-equal | Debug vtable slot |
| --- | ---: | ---: | --- |
| `0x25fe820` | 326 | 278 | `0x64336e0` |
| `0x51f7420` | 326 | 278 | `0x64a39f0` |

2 windows, 652 bytes, 556 raw-equal, not registered by this packet: RE-001-node115-harness-units registered both
extents (as `<Option<T> as Debug>::fmt`) while this packet waited to land, so `plan.json` marks them
`registered_elsewhere`; the packet adds the type identification as evidence. Both are complete #115 `.eh_frame` FDEs, equal to the rebuilt
body outside the 4-byte relocation fields; `packet.py` checks every field destination (the six data referents are
byte-equal: the "None"/"Some" strings, the variant name and length tables, the alternate-mode separators) and
rejects 556 one-bit changes. A fresh rebuild gives the same bodies.

## Observed, inferred, open

Observed: tag byte 5 is `None`; tags 0..4 index a name table and a length table whose entries in #115 read
`Alo`, `Ioc`, `Gtc`, `FrontendMarket`, `LiquidationMarket`. The alternate (`{:#?}`) path goes through the
`PadAdapter` writer via the GOT. Neither function has a direct rel32 caller; each is referenced only from a Debug
vtable slot (`.rela.dyn` RELATIVE).

Inferred: this is core `<Option<T> as Debug>::fmt` with T = the order time-in-force enum (derived `Debug` inlined),
the same variants as `src/node115-tif-name-codec`. Component orderbook; `dependency: rust-core` because the body is
the generic core implementation. Which struct Debug impl holds the vtable is not traced here.

## Build

Rust 1.95.0, `opt-level = 3`, `lto = "thin"`, `codegen-units = 2`, tikv-jemallocator 0.6.0 (vendored paths),
`-Csave-temps`. Relocation fields are decoded from #115 and checked against the names in the object, not linked.

```
sh research/work-items/RE-001-i11390-p03-tif-option-debug/rebuild.sh NEW_TARGET_DIR
python3 tools/run_tests.py --only tests/test_i11390_p03_tif_option_debug_115.py
```

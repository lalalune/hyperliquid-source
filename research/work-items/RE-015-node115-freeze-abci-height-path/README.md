RE-015 · node #115 STATIC_CONFIG consumer 0x5620340 (freeze_abci_height path)
==============================================================================

- Component / issue: found in the constants consumer census (#3909); window attributed to **abci** (see Audit follow-up). Partial identity packet: one consumer FDE.
- Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Toolchain: rustc +1.95.0, --edition=2021 --crate-type=rlib -C opt-level=3 -C overflow-checks=yes --emit=obj.
- Static analysis only; the captured binary is never executed.

Result
------

| Window | Bytes | Raw-equal (object.bin) | ET_REL relocation fields | Registry |
| --- | ---: | ---: | ---: | --- |
| 0x5620340..0x56203bb | 123 | 100/123, relocation-qualified | 7 (all destinations identified) | node115-abci-freeze-abci-height-path-5620340 (fp-abci.json) |

Audit follow-up (2026-12-17)
----------------------------

The first version registered linked.bin, the object bytes with each relocation field filled with the node's own
displacement, as a 123/123 raw-equal source. Those 23 differing bytes came from #115, not from a build. linked.bin is
removed. The window source is now object.bin (the function bytes as rustc emitted them in lib.o) with the object's own
7 relocation records (records.json `object_relocations`: GOTPCREL 9 x3, PC32 2 x4) as the mask: 100/123 raw-equal,
relocation-qualified. Placing every relocation at its identified destination still reproduces the node bytes
(`placed_destinations_equal_node`); that is a destination check, not byte credit.
The window moved from constants to abci: its force vtable 0x64aa700 / Location 0x64aa6c0 are a crate-local copy
outside the global_constants CGU (constants-CGU vtable is 0x6411220, RE-015-node115-static-config-force-instances),
and the function builds the hyperliquid_data/freeze_abci_height path. The abci attribution is inferred from behavior;
the owning crate is still unknown.

lib.rs rebuilds this FDE as

    pub fn freeze_abci_height_path() -> String {
        format!("{}/hyperliquid_data/freeze_abci_height", STATIC_CONFIG.cham_dir)
    }

The type definitions in lib.rs are copied unchanged from
RE-015-i3909-static-config-factor-and-predicates/lib.rs. The function name is ours (the binary is stripped).

Observations (records.json)
---------------------------

- The FDE is one of the 188 STATIC_CONFIG GOT consumers in RE-015-node115-static-config-force-instances; its
  force vtable 0x64aa700 is one of the 15 force vtables there, proven for exactly 1 FDE.
- Relocation anchors, each checked by rebuild.py against the binary:
  - GOT 0x64e0918 -> STATIC_CONFIG 0x64f06c0 (cell holds the RELATIVE init pointer 0x17785f0).
  - GOT 0x64df6e8 -> 0x141e3a0, already registered as alloc::fmt::format::format_inner (node115-thinlto-141e3a0).
  - GOT 0x64df9f0 -> 0x5c87d50, already registered as std Once::call (node115-std-5c87d50).
  - .rodata 0x445085: 39-byte rustc 1.95 format template, equal to the object bytes
    (c0 24 "/hyperliquid_data/freeze_abci_height" 00).
  - .data.rel.ro 0x64aa700: 40-byte force vtable; words 0..2 equal (0, 8, 8); words 3..4 are RELATIVE pointers to
    FDEs 0x5620080 and 0x5613a00 (102 B each), both already registered by foundation (node115-rsc-*), not credited here.
  - .data.rel.ro 0x64aa6c0: Location once.rs:219:20, file bytes equal.
  - PC32 0x543c610: <String as Display>::fmt, already registered (node115-upper-twin-543c610, foundation).
- Negative result: the standalone rlib object of <String as Display>::fmt (20 B) is not equal to the node copy.
  The object calls <str as Display>::fmt through the GOT; the node copy tail-calls Formatter::pad directly
  (register order differs). Inference: the node copy was inlined under ThinLTO. Not credited.

Controls
--------

- Same function reading STATIC_CONFIG.home_dir: 119 B, not equal. Reading code_dir: 123 B, 1 byte differs
  (the field displacement). So the consumer reads the String at StaticConfig+0x18 (cham_dir in this layout).
- +8 shift of each placed displacement: 7/7 fail. Bit flip of byte 0: fails.

Unknowns
--------

- The owning crate and real name of 0x5620340 are not established (stripped binary). The vtable/Location copy
  is crate-local, so the consumer sits outside the global_constants CGU.
- Which runtime path calls 0x5620340 is not traced here.

Reproduce
---------

    p=research/work-items/RE-015-node115-freeze-abci-height-path
    PYTHONDONTWRITEBYTECODE=1 python3 $p/rebuild.py --check
    (cd $p && sha256sum -c MANIFEST.sha256)
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_constants_freeze_abci_height_path_115 -v

offline.log holds the raw output of these commands plus the node disassembly of the window.

# RE-002: derived Serialize of the oracle price key enum over rmp_serde (node 115)

- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Toolchain: rustc 1.95.0, opt-level 3, overflow-checks, ThinLTO, serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.15
  (vendored copies under src/node-runtime/vendor), built offline and locked.
- Result: **3 windows, 1,977 B match outside relocation fields** (1,878 B raw-equal), one compiled body for three
  target copies: 0x25d67b0, 0x3671210, 0x50bc2b0 (659 B each). All three were unregistered before this packet.
  Numbers: offline.log.

## Observations (from the target)

- Each copy writes 81 a1 70 92 (map of one entry, key "p", array of two) when the tag byte at offset 0 is 1, then the
  u64 at offset 8 through rmp write_uint and the byte at offset 1 through the Spot/Mark/ExternalPerp serializer
  (0x22e3810 / 0x3d4d420 / 0x5361090, the callees found in RE-015-spot-mark-callers-115). Otherwise it writes 81 a1 73
  (key "s") and calls the usdtUsdcPx/nativePx serializer (0x2751d30 / 0x4207a30 / 0x4d72c90).
- Each copy has one caller, an rmp_serde Tuple serialize_element (0x2296980, 0x41d1d00, 0x5322cf0, already registered).
- The serializer argument is &mut rmp_serde::Serializer<Vec<u8>> (Vec fields cap, ptr, len at 0, 8, 16).

## Source (harness/src/main.rs)

The enum is PriceKey { s(PxSource), p(u64, SpotMarkKind) } with derived Serialize; the variant and value names are
the wire strings in the target; the harness type names are ours. RE-001-node115-p08-book-drop (oracle_hip3.rs) names the same
enum ReferenceOracleKey {s: Special(SpecialRefOracleKey), p: Perp(Perp, OracleKind)}, the key of the ReferenceOracle maps ktm and
pxdg; src/node115-spot-mark-codec models the same wire form.
Each type sits in its own module. That is what reproduces the target: with all three types in one module rustc places
their serializers in one codegen unit and inlines them (812 B); in separate units ThinLTO does not import the 519-B and
364-B callees, and PriceKey::serialize compiles to the 659 B of the target. The callee bodies compiled here are also
519 B and 364 B, equal in length to the registered target windows 0x22e3810 and 0x2751d30 (not re-registered here).

## Inference and limits

- Owner component risk since 2026-12-24 (first registered as constants, following the RE-015 Spot/Mark caller packet): the key holds an OracleKind of
  l1, so it is not a global_constants type. Evidence: RE-001-node115-constants-window-owners. The real type names are inferred.
- Relocation fields (calls to write_uint, RawVec reserve and the two variant serializers) are masked in the comparison.
  Direct calls land on complete FDE starts; 27 callee extents equal the compiled lengths, 3 differ (rmp write_uint:
  926 B compiled, 901 B in the target). No literal operands occur in this body.

## Reproduce

    python3 research/work-items/RE-002-node115-p11-price-key-rmp/rebuild.py                        (replay, no build)
    python3 research/work-items/RE-002-node115-p11-price-key-rmp/rebuild.py --build NEW_EMPTY_DIR  (compile and compare)
    python3 tools/run_tests.py --only tests/test_p11_price_key_rmp_115.py

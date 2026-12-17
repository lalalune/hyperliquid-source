# RE-004 #3908: perp asset record (PerpAssetInfo) writers of node #115

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

This packet registers 3 previously uncompared #115 functions (3 x 813 B = 2,439 B) under assets:
<PerpAssetInfo as Serialize>::serialize into an rmp-serde 1.3.0 Serializer<Vec<u8>> (struct-map config) at 0x2d3b390,
0x44a5a70 and 0x537fc50. Each equals in length a function compiled from harness/ (derive(Serialize), rustc 1.95.0,
release, ThinLTO, codegen-units 16, overflow checks, vendored crates through the [patch] table). 2,296 B are
raw-equal; the rest are relocation fields, all passing the operand check of RE-008-alt-state-decoders/census.py.
Relocation values are not linked by us; they come from #115.

## Observations
- #115 writes a fixmap/fixarray of 4 (0x84 or 0x94 by is_named), then szDecimals (write_uint), name (write_str),
  marginTableId (write_uint) and marginMode, the last through a call to the MarginMode writer (0x2924dc0, 0x3c41210,
  0x5a27570; already registered as "risk enum serialize Fam16"). The rebuilt MarginMode writer is the same length.
- The rebuild matches only when MarginMode is defined in a module other than PerpAssetInfo's (harness: mod votes).
  With both in the root module the MarginMode writer is inlined and the body is 855 B (negative control in offline.log).
- The field types come from the PerpAssetInfo decoder of RE-008-alt-state-type-decoders.

## Inferences
- modes() (a BTreeMap<u32, MarginMode> written with the same serializers) stands for the second caller of the
  MarginMode writer in #115 (0x22909f0, a map writer). Its key type is not established.

## Reproduce
    cd harness && CARGO_TARGET_DIR=OBJ RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --release --offline
    python3 writers.py --verify --rebuild OBJ/release/deps
    python3 tools/run_tests.py --only tests/test_assets_perp_asset_writers_115.py

# RE-004 #3908: perp asset record (PerpAssetInfo) writers of node #115

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

This packet registers 5 #115 functions under assets (4,533 B; 4,246 B raw-equal). The first 3 (3 x 813 B = 2,439 B) are
<PerpAssetInfo as Serialize>::serialize into an rmp-serde 1.3.0 Serializer<Vec<u8>> (struct-map config) at 0x2d3b390,
0x44a5a70 and 0x537fc50. The other 2 (2 x 1,047 B = 2,094 B, added later) are <PerpMeta as Serialize>::serialize
into the same serializer at 0x29243f0 and 0x5a26ba0. Each equals in length a function compiled from harness/ (derive(Serialize), rustc 1.95.0,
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

## PerpMeta writers (0x29243f0, 0x5a26ba0)
Observations from #115:
- The writer emits universe, pdi, marginTableIdToMarginTable, collateralToken and collateralTokenName; the map is
  iterated as a BTreeMap or as two ring-buffer slices (the L1Map of harness/m, after base_l1map of
  RE-009-i3923-abci-rmp-serde-wave9) with a 72-byte element: +0x200 holds lea rcx,[rcx+rcx*8]; lea rdi,[rdx+rcx*8].
- The pair writer 0x2290d80 writes the key (u32 at +0) and calls 0x274e900 for the value at +8, so the value is 64 B.
- 0x274e900 (MarginTable value writer) reads a String at +0, an enum at +0x18..+0x38 whose first word is the niche
  (0x8000000000000000 selects the BTreeMap root/height/len at +0x20/+0x28/+0x30, otherwise a VecDeque), and a u64 at
  +0x38. It clones them, collects the tiers into a Vec of 24-byte elements (0x3d70fd0) and writes the struct map
  description, margin_tiers, collateral_token (snake_case keys). The tier writer 0x274f300 writes lower_bound (+0),
  max_leverage (u8, +0x10), maintenance_deduction (+8).
Inference: MarginTable is a 64-byte type serialized with serde(into = "MarginTableSerde"), its tiers an
L1Map<Usd, MarginTier>. Field and type names other than the serialized keys are ours.
Negative control (offline.log): the same harness with the 56-byte MarginTableSerde as the map value gives a 1,042 B
writer (64-byte stride) against 1,047 B.
Not registered here: our MarginTable writer is 1,263 B like 0x274e900 / 0x38b60e0 but places one 7-instruction block
differently (offline.log); our MarginTier writer equals 0x274f300, which is already registered.

## Inferences
- modes() (a BTreeMap<u32, MarginMode> written with the same serializers) stands for the second caller of the
  MarginMode writer in #115 (0x22909f0, a map writer). Its key type is not established.

## Reproduce
    cd harness && CARGO_TARGET_DIR=OBJ RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --release --offline
    python3 writers.py --verify --rebuild OBJ/release/deps
    python3 tools/run_tests.py --only tests/test_assets_perp_asset_writers_115.py

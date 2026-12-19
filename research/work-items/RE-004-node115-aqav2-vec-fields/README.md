# RE-004 #3908 Aqav2TokenInfo wo and h field writers (Vec<u8> serializer)

Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

- 0x2928fd0 (1043 B, not claimed here) writes an 8-field record. It emits
  fixmap 0x88 or fixarray 0x98 from the serializer's named flag at +0x1b,
  then keys tes, trs, tea, erc, ie (string pool 0x5feb7c), and calls
  0x293efb0 for field six, 0x293d540 for ts and 0x293ff10 for field eight.
  RE-007-node115-serde-field-visitors names the same key set (tes trs tea
  erc ie wo ts h) as the field visitor of Aqav2TokenInfo.
- 0x293efb0 (394 B) writes key wo (0xa2, then 0x6f77) straight into a
  Vec<u8> held inline in the serializer (cap +0, ptr +8, len +0x10), growing
  it through 0x231e050 (RawVecInner::reserve::do_reserve_and_handle). It
  then builds the two-arm iterator of an L1Map (VecDeque of 16-byte rows,
  or BTreeMap) and calls collect_seq 0x21ff820.
- 0x293ff10 (390 B) is the same shape for key h with collect_seq 0x223d8a0.
- Two more copies of each exist, equal outside their three call fields:
  0x3d307e0 and 0x3d318d0 (callees 0x4171310, 0x416e920, 0x43bd910) and
  0x5aae4a0 and 0x5aaf780 (callees 0x52ded10, 0x5285e60, 0x5963a10). All
  callees are registered rmp-serde collect_seq or alloc reserve windows.

## Source and result

src/main.rs is the probe of RE-001-node115-residual-spot-fields with one
change: the writer is `rmp_serde::Serializer<Vec<u8>>` (owned Vec) instead
of `Serializer<&mut Vec<u8>>`. Built with Rust 1.95.0, cargo release,
ThinLTO, overflow checks and 16 codegen units (Cargo.toml).

| Window | Field | Bytes | Raw-equal | Compiled body |
|---|---|---:|---:|---|
| 0x293efb0 | wo | 394 | 382 | A |
| 0x293ff10 | h | 390 | 378 | B |
| 0x3d307e0 | wo | 394 | 385 | A |
| 0x3d318d0 | h | 390 | 381 | B |
| 0x5aae4a0 | wo | 394 | 382 | A |
| 0x5aaf780 | h | 390 | 378 | B |

6 windows, 2,352 bytes, 2,286 raw-equal. Every byte outside the three
PLT32 call fields of each body is equal (byte_progress.compare, relocation
qualified). The four copy windows reuse compiled bodies A and B; their call
fields hold the other crate copies' callees. Relocation fields are compared
masked, not linked; the destinations are read from #115 and recorded in
census.json.

Controls (offline.log): 3 codegen units give 389/384 bytes (cap and buffer
pointer reloaded after each byte store); 8 give 280/289 (write_str not
inlined, the &mut-writer shape of 0x293e980).

## Interpretation and ownership

These are rmp-serde 1.3.0 SerializeStruct::serialize_field
monomorphizations, registered as foundation / vendored-crates like the
sibling 0x293e980 and 0x293fcb0 windows. The probe's row types (i32 day,
u64 amount, History) are layout stand-ins; the field writers only call
collect_seq, so the row encoding is not tested here.

## Replay

From the repository root, Linux x86-64, Rust 1.95.0, Python 3 with capstone
and pyelftools:

    p=research/work-items/RE-004-node115-aqav2-vec-fields
    (cd $p && sha256sum -c MANIFEST.sha256)
    T=$(mktemp -d)
    (cd $p && CARGO_TARGET_DIR=$T CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked)
    python3 $p/fields.py --verify --rebuild $T/release/deps
    python3 tools/run_tests.py --only tests/test_assets_aqav2_vec_fields_115.py

## Gaps

The parent record writer 0x2928fd0 (and copies 0x3c45ec0, 0x5a2aa20), the
alloy Address writer 0x298c770 and the JSON writers 0x2928940 and
0x2928d10 are not matched. Real Aqav2TokenInfo field types (User, alloy
Address, Date, Wei) would be needed for the parent.

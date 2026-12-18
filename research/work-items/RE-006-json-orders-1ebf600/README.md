# RE-006 #3915 · Market pairing in the two JSON reader groups

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 1ea4c907f5. Which of each pair of JSON records reads Perp
quantities, and can the same assignment explain the Slab readers?

## Evidence

ELF VAs. The PerpData functions at 0x1f93130 (2,657 bytes) and
0x4124330 (2,738 bytes) each have a call at +0x606. The object
relocation at +0x607 names the Px reader. The destinations are
0x269c7a0 and 0x3f0f350. Each group contains two TwapSchedule
readers. At +0x7b6 in the lower group and +0x7c6 in the upper
group, the schedule calls an optional price reader that in turn
calls a price reader at +0xc6. Only one of the two targets in each
group equals that group's PerpData price reader. The inference
below assigns that schedule to Perp, the other to Spot.

| Market | Inner price | TwapSchedule | WaitingTwap | BookOrder | OrderCore witness | TrailingStopOrder | TriggerOrder |
|---|---|---|---|---|---|---|---|
| Perp | 0x269c7a0 | 0x1ebc510 | 0x1edd2f0 | 0x1f85720 | 0x1eb2650 | 0x1ec79d0 | 0x1f07e50 |
| Spot | 0x269c160 | 0x1f1c060 | 0x1f1e190 | 0x1ebf600 | 0x1f268b0 | 0x1ed9550 | 0x1f76370 |
| Spot | 0x3f0fac0 | 0x3ff6f50 | 0x40676f0 | 0x409a820 | 0x4068410 | 0x4086e20 | 0x408fc50 |
| Perp | 0x3f0f350 | 0x4077030 | 0x409e0a0 | 0x4025960 | 0x3fe29b0 | 0x40bf270 | 0x40f9950 |

In table order excluding the two witness columns, the lower group
has extents of 3,553, 3,277, 8,454, 3,869 and 3,132 bytes. The upper
group has 3,629, 3,347, 8,548, 3,923 and 3,204 bytes. WaitingTwap
calls TwapSchedule twice. The size helper at BookOrder +0x8da agrees
with TwapSchedule +0x748 or +0x758. The three calls at BookOrder
+0x879, TrailingStopOrder +0x3b6 and TriggerOrder +0x2c7 reach the
same OrderCore. TrailingStopOrder +0x404 returns to the same optional
price reader. The columns therefore constrain each other.

The 4,210-byte Slab readers call the vector decoder at +0x479.
The next two calls at +0xb8 and +0xa3 lead to the entry reader.
The two paths reach different BookOrder records.

| Market | Slab | Vector | Visitor | Entry | BookOrder call site |
|---|---|---|---|---|---|
| Perp | 0x4003100 | 0x3fc1750 | 0x38a5f50 | 0x4219d90 | 0x4219fcf |
| Spot | 0x409f820 | 0x3fcca40 | 0x38a1f30 | 0x4219a10 | 0x4219b6e |

incoming.txt gives caller start, site and destination from a rel32
scan of .text. Capstone verifies all 50 calls from FDE starts, eight
internal. windows.json records the complete half-open extents and
the RE-008 comparison each replaces.

## Reproduce

Linux x86-64, rustc 1.95.0, GNU c++filt, pyelftools 0.33 and
Capstone 5.0.7. From the root run the build loop through `done` in
[the reader packet](../RE-006-order-readers-19c5200/README.md#reproduce)
for the default state build, then use the same archives and clock
objects for the second feature of the locked state harness. Both
configurations use ThinLTO, 16 CGUs and overflow checks. Static only.

```bash
set -eu
p=research/work-items/RE-006-json-orders-1ebf600
q=research/work-items/RE-008-fam-a-order-decoders/state
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do
  d="$PWD/work/book-$i"
  jem=("$d"/allocator/x86_64-unknown-linux-gnu/release/build/tikv-jemalloc-sys-*/out/lib/libjemalloc_pic.a)
  test "${#jem[@]}" = 1
  CARGO_TARGET_DIR="$PWD/work/second-$i" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
    cargo +1.95.0 rustc --manifest-path "$q/b/Cargo.toml" --features second --release \
    --locked --offline -j 5 --target x86_64-unknown-linux-gnu -- \
    -Clink-arg="${jem[0]}" -Clink-arg="$d/clock.o"
done
python3 -B "$p/records.py" work/book-a work/book-b work/second-a work/second-b >work/json-orders.log
cmp "$p/offline.log" work/json-orders.log
python3 -B -m unittest tests.test_fam_a_order_decoders_115
```

Use --generate to reproduce bodies.bin and windows.json or --register
and make catalogue to replace the 24 rows in fam-a-order-decoders.json.

## Results and limitations

All 32 CGU pairs agree. Thirteen distinct raw bodies across 24 physical
FDEs give 94,661/103,687 equal bytes. layout.txt holds length, first
field offset for a symbol and the target-assisted symbol addresses
in increasing start order within that length. Applying S+A-P across
2,363 fields with repeated bindings gives 103,687 equal bytes without
masking. This does not independently predict addresses. All CIEs,
FDEs, LSDAs and 136 dispatch entries match. The replay verifies
the Expected vtables and record formatters, keys and panic records.
The serde_json source locations use the target vendor prefix and
length while preserving line and column. Each single-byte change,
short or long extent, shifted operand, corrupted dispatch entry and
damaged exception record fails comparison.

offline.log retains 60 unequal helper comparisons at 22 addresses,
including peek_error, quantity readers and all four OrderCore
witnesses. The latter measure 7,592 versus 7,590 bytes and 7,682
versus 7,680. The remaining helper checks cover non-relocation bytes
or known external slots. No credit for helpers, indirect callers,
full component layout, runtime or acceptance gates. Next isolate
the OrderCore drop flag test in both JSON groups.

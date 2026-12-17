RE-004: node 115 fee-rate struct (r, b, t, s), rmp-serde serializer 0x549a430
=============================================================================

- Component: fees (issue 3913), attribution by inference (see Observations)
- Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Toolchain: rustc 1.95.0, opt-level=3, overflow-checks, lto=thin; codegen objects taken with -C save-temps.
  Crates pinned by harness/Cargo.lock: serde 1.0.229, rmp-serde 1.3.0, tikv-jemallocator 0.6.0, and
  chrono 0.4.38 from the vendored tree src/node115-base/vendor/chrono-0.4.38 (path dependency).

Observations (from the 115 image)
---------------------------------

- FDE 0x549a430..0x549a713 (739 B) serializes a 0x78-byte struct with rmp-serde. The map/array length
  counts the fields that are written; every field is skippable:
  - key "r" (.rodata 0x928f85): four f64 at +0x00..+0x20, skipped when all four are 0.0; written through
    the out-of-line newtype serializer 0x52f88e0 with the 15-byte name "FeeRateMapSerde" (0x929be6),
    the same FeeRateMap/FeeRateMapSerde pair as RE-004-node115-vip-fees-rmp.
  - key "b" (0x928f88): f64 at +0x20, skipped when 0.0, write_f64 0x4e380c0.
  - key "t" (0x929552): a value at +0x28 whose i32 at +0x68 (= +0x40 inside it) is tested against 0
    for the skip, then 0x54981f0 is called with a pointer to +0x28. Read as Option<DayRates> whose None
    niche is the NonZeroI32 inside chrono::NaiveDate (chrono 0.4.38 layout).
  - key "s" (0x929557): f64 at +0x70, skipped when 0.0, write_f64.
- Other callees: write_map_len 0x57ce100, write_array_len 0x57ceba0, write_str 0x57cf860.
- Callee 0x54981f0 (750 B, keys "b", "n", "e"): two FeeRateMap fields skipped when all rates are zero, then
  "e" through 0x53072d0, an rmp collect_str instance whose Display call goes through GOT 0x64e1158 to
  0x1628bc0, which decodes a packed year/ordinal i32 (year = v >> 13, ordinal table lookup, year >= 10000
  branch): chrono NaiveDate Debug. So "e" is a chrono::NaiveDate serialized by the chrono serde impl.
- The keys sit in the fee key block used by the other RE-004 fee serializers (0x928f8x, 0x92955x).
  Attribution to fees is an inference from that block and the FeeRateMapSerde type. Field meanings are
  not recovered; DayParent, DayRates, r, b, t, s are descriptive names.

Reconstruction
--------------

harness/src/main.rs, module vip: DayParent { r: FeeRateMap (skip zero_map), b: f64 (skip f_zero),
t: Option<DayRates> (skip Option::is_none), s: f64 (skip f_zero) }. zero_map is a 4-tuple equality
against (0.0, 0.0, 0.0, 0.0). Negative control: b and t without skip_serializing_if give an 869 B body
(offline.log).

Result (see offline.log)
------------------------

| Window | Bytes | Raw-equal | Relocation-qualified | Relocations |
| --- | ---: | ---: | --- | ---: |
| node115-fees-day-rates-parent-rmp-549a430 | 739 | 685 | yes | 15 |

Every relocation is bound: call fields must land on the observed callee address (CALL_VA in verify.py)
and string fields on the observed key address (STRING_VA). All 739 one-bit corruptions of the target body
are rejected.

Partial, not credited
---------------------

- 0x54981f0 (DayRates::serialize, 750 B): the harness builds 749 B with 240 raw-equal bytes. The only
  instruction difference is scheduling in the entry block (the zero-extension of the first is-zero flag is
  placed after the second map compare instead of before it), which shifts every later offset by one byte.
  Not registered. The predicate form matters: iter().all, any or a for loop give an or-of-une form
  (725 B), [f64; 4] == [0.0; 4] gives 755 B; only tuple equality gives the target and-of-oeq form.
  These variant sizes come from scratch builds and are not in offline.log.
- 0x28b84f0 (739 B, 684 raw-equal) uses the same keys but other rmp helper copies (audit rule h); listed by
  verify.py and not credited.

Overlap check: python3 tools/byte_window_overlaps.py printed nothing after registration (offline.log).

Reproduce
---------

python3 verify.py (replay, no build) and python3 verify.py --build (needs the pinned crates in the local
cargo cache; cargo runs with --offline --locked). No target execution and no Hyperliquid network access.

# RE-004 #3913: the DayRates pretty JSON writer 0x5497eb0 matches outside relocation fields

- Component ID: fees (RE-004), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- Target: Linux x86-64 node #115, artifacts/node/115/hl-node,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only;
  the binary is never executed.
- Status: **matches (relocation-qualified)** for one window, 0x5497eb0..0x54981e5 (821 B), which was
  registered as an unmatched extent (797 B rebuild) by [RE-004-fees-day-pretty](../RE-004-fees-day-pretty/README.md).
  This packet replaces that registry entry (node115-fees-day-pretty-5497eb0 becomes
  node115-fees-day-rates-5497eb0, same extent). No new extent, no progress gate change.

## Reproduce

From the repository root, Rust 1.95.0, Python 3.12 with Capstone:

    bash research/work-items/RE-004-node115-fees-day-rates/build.sh
    python3 research/work-items/RE-004-node115-fees-day-rates/census.py
    python3 research/work-items/RE-004-node115-fees-day-rates/census.py --replay
    (cd research/work-items/RE-004-node115-fees-day-rates && sha256sum -c MANIFEST.sha256)

build.sh builds the dependency set of RE-004-node115-token-info-writers/harness (serde 1.0.229,
serde_json 1.0.154 with raw_value, chrono 0.4.38, tikv-jemallocator 0.6.0; offline, locked) into two
independent target directories under work/fees-day-rates, then compiles daily.rs with rustc 1.95.0:
-O, overflow checks, 16 codegen units, ThinLTO, save-temps. It also builds the unchanged
RE-004-fees-day-pretty daily.rs with the same flags as a negative control, and runs the three model tests.
census.py --replay needs no build: it rechecks census.json and bodies.bin against the ELF.
[offline.log](offline.log) is the recorded run of the build and the two census modes.

## Observations (offline.log)

- Both builds give the same 821-byte DayRates serializer; the #115 FDE is 0x5497eb0..0x54981e5 (821 B).
  746 bytes are raw-equal; every other byte lies in one of 21 four-byte relocation fields, and all
  bytes outside the fields are equal.
- The 21 fields are bound to #115 targets: direct calls to serialize_entry 0x5078020 (two, the b and
  n rate maps), serialize_key 0x510d230, collect_str 0x4fcd9a0 (the e date) and
  RawVec do_reserve_and_handle 0x5963a10 (five); GOT slots for memcpy (GLOB_DAT), core::panicking::panic
  0x1680e60, the add and sub overflow panics 0x1681da0 / 0x1681e40 and serde_json Error::syntax
  0x5c54800 (RELATIVE); the one-byte keys b 0x928f88, n 0x928f87, e 0x928f77; one panic message and
  three serde_json/src/ser.rs Locations (line and column compared).
- Each of the 821 single low-bit changes of the target body is rejected by the binding.
- The object FDE program and its 24-byte CIE equal those of #115 (CIE pointer and initial location excluded).
- The 169-byte FeeRateMap entry the body calls is byte-identical to the body RE-004-fees-day-pretty
  records for 0x5078020, so the callee binding refers to the same compiled function.
- Negative control: the unchanged RE-004-fees-day-pretty daily.rs under the same flags gives 797 B.
- The same build gives DayParent at 1,191 B against 1,207 B in #115 (0x5499f70). That window stays an
  unmatched extent and is not touched here.
- Twin 0x28b6160 (821 B, a copy in another crate region) is equal outside the same fields; it calls
  other copies of the callees and is not credited here.

## Source changes against RE-004-fees-day-pretty daily.rs (inference)

1. FeeRateMapSerde holds a [f64; 4] instead of a tuple, as in
   [RE-004-fees-rate-array](../RE-004-fees-rate-array/README.md); serialize_rates is then 2,032 B,
   the length of 0x543c650.
2. The two zero tests (FeeRateMap::is_zero and the DayRates skip function) call one function in a
   separate module, zero::zero_arr, a tuple comparison of the four lanes with 0.0. With the
   comparisons local to the vip module the DayRates body differs (797 B, the negative control,
   which also keeps the tuple FeeRateMapSerde).
3. The inline-threshold flags of RE-004-fees-day-pretty are not used; offline.log shows the build
   without them.

The module boundary is a reconstruction device that reproduces the code layout; it is not evidence
of the original module structure. Names are inferred from the field keys and their use.

## Not claimed

DayParent 0x5499f70, the entries 0x5078020 / 0x50793a0 and the array writer 0x543c650 (registered by
their own packets), the callee implementations, the twin 0x28b6160, data objects and vtables.

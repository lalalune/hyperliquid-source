# RE-001-node115-p06-f64-outline

Status: **matches outside relocations** for 2 new node #115 windows (1,382 B, 1,278 B raw-equal). No gate flip.

## Observations (offline.log, census.json)
- 0x3bf0e80 (548 B) writes `EmaTracker {num, denom, decay_duration, last_sample_time, n_samples}` (keys from #115) through
  `rmp_serde::Serializer<&mut FallibleWriter>`. It is the 547-B writer 0x2baf7f0 of RE-001-node115-residual-ema-tracker
  except that each f64 goes through an out-of-line call to rmp-serde `serialize_f64` (0x4199450, 486 B, `write_f64` inlined in it)
  instead of a direct call to rmp `write_f64`.
- 0x3673480 (834 B) is the S781 v/m/b record of RE-009-i3923-abci-rmp-serde-wave9 (`m: Option<f64>`, `v: L1Map<u64, 40-byte value>`,
  `b`: 32-byte value with an out-of-line writer) with the same out-of-line `serialize_f64` call (the 781-B 0x5a03320 inlines it).
- `build.sh` copies the vendored rmp-serde 1.3.0 into the output directory and marks `serialize_f64` of `&mut Serializer`
  `#[inline(never)]`, then builds `harness/` (rustc 1.95.0, thin LTO, 16 codegen units, jemalloc, vendored serde 1.0.229,
  rmp 0.8.14, chrono 0.4.38; the dependency set of RE-006-node115-orderbook-twap-writers). With the patch the two bodies are 548 and
  834 B and `census.py` (the shared RE-010-alt-trading-state-json-decoders census) finds them equal to #115 outside relocation
  fields, with every relocation destination kind checked (`operands` in census.json).

## Method note
- The `#[inline(never)]` on `serialize_f64` is a codegen-context control, as in RE-001-i3917-bridge-vote-tracker-serializers
  (which uses the same patch for 0x420ccf0). It stands in for whatever kept `serialize_f64` out of line in the #115 crate
  (probably a codegen-unit split: the 486-B body is too large for ThinLTO import). It is not a claim about the rmp-serde source.
- The unpatched builds of RE-001-node115-residual-ema-tracker and RE-009-i3923-abci-rmp-serde-wave9 give the inlined forms
  (their registered 547-B and 781-B bodies); this packet does not rebuild them.

## Inferences
- Owners follow the registered siblings: EmaTracker writers are exchange (0x3bf09c0, 0x2baf7f0, 0x2baf330), the v/m/b writers abci
  (0x5a03320, 0x2d21860). RE-001-node115-function-owners lists both as `lead`.
- `RowValue` and `Guard32` are layout stand-ins; the real type names are unknown.
- Other #115 functions also call 0x4199450 with other record types; they are left to their part lists.

## Reproduce
`bash build.sh OUTDIR` then `python3 census.py --verify --rebuild OUTDIR/obj`; `python3 census.py --verify` checks the stored
bodies against #115 without a build (offline.log).

# RE-004: node 115 VIP fee struct rmp-serde serializer

- Component: fees (issue 3913)
- Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Toolchain: rustc 1.95.0, opt-level=3, overflow-checks, lto=thin; codegen objects taken with -C save-temps.
  Crates pinned by harness/Cargo.lock: serde 1.0.229, rmp-serde 1.3.0, tikv-jemallocator 0.6.0.

## Observations (from the 115 image)

- FDEs 0x5496770..0x5496912 and 0x2764f60..0x2765102 (418 B each) serialize a three-field struct with
  rmp-serde: map/array length 3, then ntl_cutoff (u64 at +0x20, written by an unsigned-int writer),
  rates (32 bytes at +0x00 copied to the stack and passed to serialize_newtype_struct with the name
  FeeRateMapSerde) and staking_keep_frac_for_referrer (f64 at +0x28).
- The newtype callee (0x52f88e0) writes a fixarray of 4 and four f64 values for the inner value.
- The field names sit next to the strings of the fee tier serializer matched in
  RE-004-node115-maker-fraction-tier-rmp (0x929b58: maker_fraction_cutoff, add, VipFees, ntl_cutoff,
  staking_keep_frac_for_referrer, ...).

## Reconstruction

harness/src/main.rs, module vip. Two source details are needed for identity and are shown by the build:

- ntl_cutoff is a derived newtype over u64. As a plain u64 field (negative control) the body is 420 B and
  the value load is hoisted above the key write; the target loads it after the key write.
- rates is serialized through serde(into = FeeRateMapSerde) from a Copy type, which produces the 32-byte
  stack copy. A 4-tuple inner value and four named f64 fields converted to [f64; 4] both reproduce the
  same 418 bytes; an [f64; 4] inner value without that conversion (first try) copies the halves in the
  other order. The exact original inner type is therefore not determined by this function.

## Result (see offline.log)

| Window | Bytes | Raw-equal | Relocation-qualified | Relocations |
| --- | ---: | ---: | --- | ---: |
| node115-fees-vip-fees-rmp-5496770 | 418 | 376 | yes | 12 |

Each relocation is bound: string fields must point at the exact name bytes, and every call field must land
on an FDE start with one destination per callee label. All 418 one-bit corruptions of each target body are
rejected. Negative control (verify.py --build): ntl_cutoff as a plain u64 gives VipFees::serialize bodies of
3, 420 and 848 B, none equal to the rebuilt body.

## Unknowns

- Original Rust type names other than FeeRateMapSerde are not recovered; VipFees, Ntl and FeeRateMap are
  descriptive names. The newtype callee 0x52f88e0 and the caller of this function are not matched here.
- The harness also contains the tier model of RE-004-node115-maker-fraction-tier-rmp; with the vip module
  added, ThinLTO inlines differently there, so that packet keeps its own harness.

## Reproduce

python3 verify.py (replay, no build) and python3 verify.py --build (needs the pinned crates in the local
cargo cache; cargo runs with --offline --locked). No target execution and no Hyperliquid network access.

## Twin withdrawn (audit rule h, 2026-12-17)

- The same-size copy at 0x2764f60 was registered earlier as window node115-fees-vip-fees-rmp-2764f60 by reusing this source. Its strings
  are the same, but its calls land on other rmp helper copies whose bodies differ from the canonical
  callees (verify.py prints the callee pairs and sizes; e.g. write_map_len 0x57ce100 735 B vs 0x25e7670
  713 B). It is a different monomorphization, so relocation masking hid different callees. The window
  is removed from research/byte-windows/fp-fees.json and is no longer credited; it stays 418 B, 370 B
  raw-equal to the rebuilt body as an observation only. The Result table above lists the credited window.

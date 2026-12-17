# RE-004: node 115 fee tier rmp-serde serializer

- Component: fees (issue 3913)
- Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Toolchain: rustc 1.95.0, opt-level=3, overflow-checks, lto=thin; codegen objects taken with -C save-temps.
  Crates pinned by harness/Cargo.lock: serde 1.0.229, rmp-serde 1.3.0, tikv-jemallocator 0.6.0.

## Observations (from the 115 image)

- FDEs 0x5495d30..0x5495e43 and 0x2764510..0x2764623 (275 B each) serialize a two-field struct through
  a MessagePack serializer whose first word points at a Vec<u8>: a config byte at serializer +0xb selects
  write_map_len(2) or write_array_len(2), then each field writes its name (named mode only) and an f64.
- The field-name strings referenced from 0x5495d30 are maker_fraction_cutoff (0x929b58, 21 bytes) and
  add (0x929b6d, 3 bytes).
- 0x5495d30 is called three times from the function around 0x52c8980, a sequence serializer that walks
  16-byte elements (a Vec of this struct; both the known-length and the buffered unknown-length paths).

## Reconstruction

harness/src/main.rs declares tier::MakerFractionTier with derive(Serialize) and two f64 fields in that
order. The sibling structs in the others and sched modules exist only so the rmp write helpers have several
callers; ThinLTO then keeps write_map_len, write_array_len, write_str and write_f64 out of line, as in 115.

## Result (see offline.log)

| Window | Bytes | Raw-equal | Relocation-qualified | Relocations |
| --- | ---: | ---: | --- | ---: |
| node115-fees-maker-fraction-tier-rmp-5495d30 | 275 | 247 | yes | 8 |

Both windows match outside relocation fields with the same rebuilt body (rebuilt.hex). Each relocation is
bound: the two string fields must point at the exact field-name bytes, and every call field must land on an
FDE start, with one destination per callee label. All 275 one-bit corruptions of each target body are rejected.

Negative control (verify.py --build): serializing only the tier schedule (no sibling serializers) gives
MakerFractionTier::serialize bodies of 3, 688 and 1012 B, none of them 275 B, because the write helpers
are inlined. An earlier scratch build with a single type gave 430 B for the same reason.

## Unknowns

- The original Rust type name and module are not recovered; MakerFractionTier is a descriptive name.
- The struct that owns the Vec of tiers (caller near 0x52c8980) is not reconstructed here.
- Call destinations are bound to FDE starts only; their identity as rmp::encode helpers is inferred from
  their behaviour and the rebuilt relocation symbols, not separately matched in this packet.

## Reproduce

python3 verify.py (replay, no build) and python3 verify.py --build (needs the pinned crates in the local
cargo cache; cargo runs with --offline --locked). No target execution and no Hyperliquid network access.

## Twin withdrawn (audit rule h, 2026-12-17)

- The same-size copy at 0x2764510 was registered earlier as window node115-fees-maker-fraction-tier-rmp-2764510 by reusing this source. Its strings
  are the same, but its calls land on other rmp helper copies whose bodies differ from the canonical
  callees (verify.py prints the callee pairs and sizes; e.g. write_map_len 0x57ce100 735 B vs 0x25e7670
  713 B). It is a different monomorphization, so relocation masking hid different callees. The window
  is removed from research/byte-windows/fp-fees.json and is no longer credited; it stays 275 B, 243 B
  raw-equal to the rebuilt body as an observation only. The Result table above lists the credited window.

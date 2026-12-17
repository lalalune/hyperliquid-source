RE-004: node 115 staking discount tier rmp-serde serializer
===========================================================

- Component: fees (issue 3913)
- Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Toolchain: rustc 1.95.0, opt-level=3, overflow-checks, lto=thin; codegen objects taken with -C save-temps.
  Crates pinned by harness/Cargo.lock: serde 1.0.229, rmp-serde 1.3.0, tikv-jemallocator 0.6.0.

Observations (from the 115 image)
---------------------------------

- FDE 0x54975d0..0x54976cf (255 B) serializes a two-field struct with rmp-serde: map or array length 2
  (chosen at run time from the serializer config byte at +0xb), then key "boms" (.rodata 0x459ef0, 4 B)
  and the f64 at +0x00, then key "discount" (.rodata 0x459470, 8 B) and the f64 at +0x08.
- Its callees are the rmp helpers already named by RE-004-node115-maker-fraction-tier-rmp and
  RE-004-node115-vip-fees-rmp: write_map_len 0x57ce100, write_array_len 0x57ceba0, write_str 0x57cf860,
  write_f64 0x4e380c0.
- It is the element serializer of the Vec walked by 0x528fff0, which is called by 0x5679010, the
  serialize_field for key "stake_discount_tiers" (.rodata 0x928fe4) with inner key "tiers". The repo
  tiers.rs already names this type StakeDiscountTier (bps_of_max_supply_staked, discount); "boms" is the
  serialized name of the first field.

Reconstruction
--------------

harness/src/main.rs, module vip (StakeDiscountTier, Frac). One source detail is needed for identity and
is shown by the build: both fields are derived newtypes over f64. As plain f64 fields (negative control)
the f64 is loaded before the key write and spilled around the write_str call, giving 275 B; the target
loads each value after its key write. The newtype name Frac is descriptive, not recovered.

Result (see offline.log)
------------------------

| Window | Bytes | Raw-equal | Relocation-qualified | Relocations |
| --- | ---: | ---: | --- | ---: |
| node115-fees-stake-discount-tier-rmp-54975d0 | 255 | 227 | yes | 8 |

Each relocation is bound: string fields must point at the exact name bytes and every call field must land
on an FDE start with one destination per callee label. All 255 one-bit corruptions of the target body are
rejected. Negative control (verify.py --build): plain f64 fields give StakeDiscountTier::serialize bodies of
3, 275 and 771 B, none equal to the rebuilt body.

Not credited
------------

- 0x2766080 (255 B, 225 B raw-equal to the canonical body) is a second copy with the same strings, but its
  calls land on other rmp helper copies (write_map_len 0x25e7670 713 B vs 0x57ce100 735 B, write_str
  0x25e8750 1184 B vs 0x57cf860 1201 B, ...). verify.py prints this comparison. It is a different
  monomorphization (different serializer or writer type) and is not registered from this source.
- The callers 0x528fff0 and 0x5679010 and the parent 0x56795d0 are not matched here.

Overlap check: python3 tools/byte_window_overlaps.py printed nothing after registration (offline.log).

Reproduce
---------

python3 verify.py (replay, no build) and python3 verify.py --build (needs the pinned crates in the local
cargo cache; cargo runs with --offline --locked). No target execution and no Hyperliquid network access.

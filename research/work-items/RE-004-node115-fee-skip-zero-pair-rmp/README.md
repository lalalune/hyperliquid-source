RE-004: node 115 fee-state skip-if-zero u64 pair, rmp-serde serializer
=====================================================================

- Component: fees (issue 3913), attribution by inference (see Observations)
- Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Toolchain: rustc 1.95.0, opt-level=3, overflow-checks, lto=thin; codegen objects taken with -C save-temps.
  Crates pinned by harness/Cargo.lock: serde 1.0.229, rmp-serde 1.3.0, tikv-jemallocator 0.6.0.

Observations (from the 115 image)
---------------------------------

- FDE 0x548e850..0x548e96f (287 B) serializes a struct of two u64 fields at +0x00 and +0x08 with
  rmp-serde. The map/array length is the number of non-zero fields; each field is written only when
  non-zero, with key "b" (.rodata 0x928f88) then key "s" (.rodata 0x929557), values via write_uint 0x57d00b0.
- Other callees: write_map_len 0x57ce100, write_array_len 0x57ceba0, write_str 0x57cf860 (named by the
  earlier fee rmp packets).
- Callers: 0x52fc590 calls it twice; 0x52fc590 is called by 0x52aa060, which is called by 0x548dce0.
  The keys sit in the same .rodata key block as the fee-schedule keys: "b" 0x928f88, then "tiers"
  0x928f9b, "referral_discount", "referrer_keep" 0x928fb1, "stake_discount_tiers" 0x928fe4. Attribution
  to fees is an inference from that block and the neighbouring fee serializers 0x5495d30, 0x5496770 and
  0x54975d0. The field meanings are not recovered; BuySell, buy and sell are descriptive names.

Reconstruction
--------------

harness/src/main.rs, module vip: BuySell with fields buy: u64 and sell: u64, each annotated
#[serde(rename = "b" or "s", skip_serializing_if = "is_zero")]. Negative control: without
skip_serializing_if the serializer is a different body; offline.log lists the sizes.

Result (see offline.log)
------------------------

| Window | Bytes | Raw-equal | Relocation-qualified | Relocations |
| --- | ---: | ---: | --- | ---: |
| node115-fees-skip-zero-pair-rmp-548e850 | 287 | 261 | yes | 8 |

Every relocation is bound: call fields must land on an FDE start with one destination per callee label;
string fields must point at the key byte and, because 1-byte keys are ambiguous, at the observed address
given by STRING_VA in verify.py. All 287 one-bit corruptions of the target body are rejected.

Not credited
------------

verify.py lists eight same-size FDEs that are at least 70% raw-equal: 0x2758990, 0x2899120, 0x2bb4720,
0x3675070, 0x3675190, 0x3692e10, 0x4d763d0, 0x4d77470. Each one references other key strings or calls
rmp helper copies at other addresses, so none is covered by this source (audit rule h). 0x4d763d0 and
0x4d77470 call the same helpers with keys a, c and s, r from another string block; they are probably
other components structs of the same shape and are left to their owners.

Overlap check: python3 tools/byte_window_overlaps.py printed nothing after registration (offline.log).

Reproduce
---------

python3 verify.py (replay, no build) and python3 verify.py --build (needs the pinned crates in the local
cargo cache; cargo runs with --offline --locked). No target execution and no Hyperliquid network access.

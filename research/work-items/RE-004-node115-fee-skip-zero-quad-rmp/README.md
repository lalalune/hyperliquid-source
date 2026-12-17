RE-004: node 115 fee-state skip-if-zero quad, rmp-serde serializer
=================================================================

- Component: fees (issue 3913), attribution by inference (see Observations)
- Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Toolchain: rustc 1.95.0, opt-level=3, overflow-checks, lto=thin; codegen objects taken with -C save-temps.
  Crates pinned by harness/Cargo.lock: serde 1.0.229, rmp-serde 1.3.0, tikv-jemallocator 0.6.0.

Observations (from the 115 image)
---------------------------------

- FDE 0x547a880..0x547aa69 (489 B) serializes a struct of four 8-byte fields (+0x00, +0x08, +0x10,
  +0x18) with rmp-serde. The map/array length is the number of non-zero fields and each field is written
  only when non-zero: key "w" (.rodata 0x929a15) and key "u" (0x928f95) with write_uint 0x57d00b0, then
  key "C" (0x929550) and key "P" (0x929551) with write_sint 0x4e386d0 (signed values).
- Other callees: write_map_len 0x57ce100, write_array_len 0x57ceba0, write_str 0x57cf860.
- Caller: 0x5290590 (2125 B), a collection serializer next to 0x528fff0, the stake_discount_tiers element
  walk. The keys sit in the fee key block that also holds "b" and "s" of RE-004-node115-fee-skip-zero-pair-rmp
  (0x928f88, 0x929557) and "tiers", "referrer_keep", "stake_discount_tiers". Attribution to fees is an
  inference from that block and the neighbouring fee serializers. Field meanings are not recovered; Quad,
  w, u, c and p are descriptive names.

Reconstruction
--------------

harness/src/main.rs, module vip: Quad with w: u64, u: u64, c: i64, p: i64, each annotated
#[serde(rename = ..., skip_serializing_if = ...)] with an is-zero predicate. Negative control: w and C
without skip_serializing_if give a 462 B body (offline.log).

Result (see offline.log)
------------------------

| Window | Bytes | Raw-equal | Relocation-qualified | Relocations |
| --- | ---: | ---: | --- | ---: |
| node115-fees-skip-zero-quad-rmp-547a880 | 489 | 441 | yes | 14 |

Every relocation is bound: call fields must land on an FDE start with one destination per callee label;
string fields must point at the key byte and, because 1-byte keys are ambiguous, at the observed address
given by STRING_VA in verify.py. All 489 one-bit corruptions of the target body are rejected.

Not credited
------------

verify.py lists five same-size FDEs that are at least 70% raw-equal: 0x23cc3b0, 0x2bae5b0, 0x3bef6d0,
0x4493cd0, 0x537dc30. Each one references other key strings or calls rmp helper copies at other
addresses (0x2bae5b0 and 0x3bef6d0 have the same keys but other helper copies), so none is covered by
this source (audit rule h).

Overlap check: python3 tools/byte_window_overlaps.py printed nothing after registration (offline.log).

Reproduce
---------

python3 verify.py (replay, no build) and python3 verify.py --build (needs the pinned crates in the local
cargo cache; cargo runs with --offline --locked). No target execution and no Hyperliquid network access.

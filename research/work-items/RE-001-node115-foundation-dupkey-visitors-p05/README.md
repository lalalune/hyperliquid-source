# RE-001 3906: duplicate-key IndexMap sequence visitors at 0x2b5d5d0 and 0x2b5f7b0 (foundation, part p05)

Linux x86-64 node #115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

## Observations

- Both functions are MapVisitor::visit_seq bodies that build an IndexMap with RandomState (TLS keys read and
  incremented), loop over next_element (out of line), hash the key (0x2b6e540), insert (0x26f3380) and return
  Error::custom("duplicate key") when insert returns an old value. Bucket entries are 0xe8 bytes.
- 0x2b5d5d0 (839 B) is called from serde_json deserialize_seq at 0x1e3a352: no size hint, empty map.
- 0x2b5f7b0 (1023 B) is called from rmp_serde any_inner at 0x19f4f59: u32 length hint, capped at 0x1249
  (1 MiB / 224, so (K, V) is 224 bytes).
- Layout read from the bodies: key = 20 bytes, align 4 (copied as 8 + 8 + 4 bytes); value = 200 bytes, align 8,
  u64 at +0, a u32 at +8 that the node tests for zero (the None niche of Option<(K, V)>), 188 more bytes copied
  with memcpy; no drop of the key or of a replaced value, so neither type owns heap data.

## Result

| Window | Bytes | Raw equal | Relocation fields | Equal outside relocations |
|---|---:|---:|---:|---|
| 0x2b5d5d0 | 839 | 749 | 22 | yes |
| 0x2b5f7b0 | 1023 | 912 | 27 | yes |

Two new windows, 1862 bytes, 1661 raw-equal, registered under foundation in
research/byte-windows/foundation-dupkey-visitors-p05.json. The relocation fields include the RandomState KEYS
TLS slot (GOTTPOFF relaxed to an immediate, gottpoff-ie-le) and its local-exec TPOFF32 in the init path.
Every byte outside the relocation fields is checked by a single-byte control (offline.log).

## Build

harness/ is a trimmed copy of the RE-001-node115-alt-indexmap-dupkey-visitors harness (same toolchain and
vendored crates: rustc 1.95.0, opt-level 3, thin LTO, overflow checks, jemalloc, indexmap 2.7.1, hashbrown 0.15.2,
serde_json 1.0.154, rmp-serde 1.3.0) with stand-in types K20([u8; 20]) and VA(u64, NonZeroU32, [u32; 47]).
Two more instances with the same layout (VB, VC) stay in the crate: with only one instance the codegen-unit
split changes and next_element is inlined into the visitor (804 bytes instead of 839; seen in this run).

## Inferences and limits

- Attributed to foundation like the other first-party duplicate-key visitors (the inline "duplicate key" literal and
  the serde_json / rmp_serde callers). The real key is likely a 20-byte address; the real value type is not named.
- Callee bodies are not compared. The rmp bin-sequence copy of the same visitor at 0x2b528f0 (1089 B) differs from
  this build only in the order of the size-hint instructions (our 1093 B, mnemonic ratio 0.91) and is not registered.

## Reproduce

    python3 -B research/work-items/RE-001-node115-foundation-dupkey-visitors-p05/verify.py --build
    python3 -B research/work-items/RE-001-node115-foundation-dupkey-visitors-p05/verify.py
    python3 -B -m unittest tests/test_foundation_dupkey_visitors_p05_115.py

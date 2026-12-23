# RE-001 3906: duplicate-key IndexMap sequence visitor at 0x2b5c070 (foundation, part p02)

Linux x86-64 node #115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

## Observations

- 0x2b5c070 (880 B, complete .eh_frame FDE) is a MapVisitor::visit_seq body that builds an IndexMap with RandomState
  (TLS keys read and incremented), loops over next_element, hashes and inserts each pair, and returns
  Error::custom("duplicate key") when insert returns an old value. Direct callees: 0x1ddbd70 (next_element),
  0x2b6e540 (hash), 0x26ed6b0 (insert), 0x2e324f0, 0x26a0430, 0x2a95120, 0x2ac6160, 0x63f0a50; plus seven
  GOT-indirect calls. Inference: the indirect calls after insert free heap memory, consistent with a String value.
- It is called from serde_json deserialize_seq at 0x1e2fe85 (direct call, checked by verify.py); no size hint.
- Buckets are 56 bytes: hash (8) + 20-byte key + 24-byte String value.

## Result

| Window | Bytes | Raw equal | Relocation fields | Equal outside relocations |
|---|---:|---:|---:|---|
| 0x2b5c070 | 880 | 786 | 23 | yes |

One new window, 880 bytes, 786 raw-equal, registered under foundation in
research/byte-windows/foundation-dupkey-visitors-p02.json. The relocation fields include the RandomState KEYS TLS
slot (GOTTPOFF relaxed to an immediate, gottpoff-ie-le, as in the p05 packet). Every byte outside the relocation
fields is checked by a single-byte control (742 rejected, offline.log).

## Build

harness/ is a copy of the RE-001-node115-foundation-dupkey-visitors-p05 harness (same toolchain and vendored
crates: rustc 1.95.0, opt-level 3, thin LTO, jemalloc, indexmap 2.7.1, hashbrown 0.15.2, serde_json 1.0.154; crate
names kept as hl_node115_p05_dupkey*). The only change is in crate_b/src/lib.rs: two more instances
drive::<KS, String> and drive::<K20, String> with K20([u8; 20]) and KS([u8; 16], u32).

## Inferences and limits

- Both String-valued instances compile to the same 880-byte body (offline.log lists two qualifying symbols with one
  body digest), so the build does not decide whether the real key is one 20-byte array or a 16 + 4 split. The key is
  most likely a 20-byte address; the real key and value type names are not known. Labels say "layout stand-in types".
- Attributed to foundation like the other first-party duplicate-key visitors (inline "duplicate key" literal,
  serde_json caller).
- Callee bodies (next_element, IndexMap hash/insert, the String drop) are not compared here.
- Relocation fields are taken from our object file relocations; no values were decoded from #115 to fill them.

## Reproduce

    python3 -B research/work-items/RE-001-node115-foundation-dupkey-visitors-p02/verify.py --build
    python3 -B research/work-items/RE-001-node115-foundation-dupkey-visitors-p02/verify.py
    python3 -B -m unittest tests/test_foundation_dupkey_visitors_p02_115.py

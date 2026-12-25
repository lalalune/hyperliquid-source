# RE-002: alloy-primitives Signature JSON serializer 0x22ddef0, relocation-qualified match (#3918)

Status: **relocation-qualified match of one complete FDE (605 B); one new dependency window registered.** Gate unchanged.
Owner: dependency `vendored-crates` (alloy-primitives `signature::sig::signature_serde`), not first-party evm credit.

Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations (from `offline.log`)

| target | FDE size | object size | relocations | raw-equal | non-relocation bytes unequal | literals checked / unequal |
|---|---:|---:|---:|---:|---:|---:|
| `0x22ddef0` HumanReadableRepr::serialize | 605 | 605 | 20 (80 B) | 535 | 0 | 5 / 0 |

- `qualify.py --rebuild` builds `harness/` offline (cargo +1.95.0, vendored crates from `src/node-runtime/vendor`,
  `-Csave-temps`), takes the function and its relocation records from the post-ThinLTO object, masks only the
  relocation fields and compares every other byte with the target: 0 unequal. Every exact object symbol decodes
  to one target destination and distinct symbols to distinct destinations (`object.json`, `symbol_to_target`).
- Referenced data literals equal the target: keys `r` (`0x5ea95f`), `s` (`0x5ea960`), `yParity` (`0x5ea958`),
  `v` (`0x5eabb3`) and the serde_json `ser.rs` 2022:9 panic `Location` `0x642dc18`.
- `verify.py --rebuild`: the linked body equals the committed `built-sig.bin`; shape diff 0 (147 instructions,
  10 direct calls) against the target.
- Single caller `0x25b6277`. It copies 64 bytes (r, s) from its argument and stores `Some(y_parity as u64)` in
  both 16-byte option fields from the byte at `+0x40`: the human-readable branch of alloy-primitives
  `impl Serialize for Signature`, inlined into its caller.
- Negative controls: `verify.py --cgu 16` gives 580 B and 26 shape diff lines; `qualify.py --no-remap` leaves
  0 unequal code bytes but 1 unequal literal of 5 (the Location file name).

## Inferences

- `0x22ddef0` is the serde-derived `Serialize for HumanReadableRepr { r: U256, s: U256, yParity: Option<U64>,
  v: Option<U64> (skip_serializing_if is_none) }` from alloy-primitives `src/signature/sig.rs` (the struct text is
  the same in 1.5.2, 1.6.1 and 1.7.3, so this function does not decide the version), instantiated for
  `serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>`.
- The harness is the RE-011 0x22eab20 harness (same serde 1.0.229, serde_json 1.0.154, profile and CGU-shaping
  types) with the struct added in a module `signature_serde`. `U256` and `U64` are local stand-ins whose
  `serialize` is `inline(never)`. #115 calls the real ruint serializer at `0x29fed00` and the out-of-line
  `serialize_entry::<Option<U64>>` at `0x2593780`, so only relocation fields depend on them.

## Unknowns

- The exact alloy-primitives version, and the real `U64` serializer body behind `0x2593780` (not compared here).

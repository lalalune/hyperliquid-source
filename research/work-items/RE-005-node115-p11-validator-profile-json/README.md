# RE-005 node 115: serde_json writers of ValidatorProfile (p11)

- Target: Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component: `action-wire` (same owner as the registered MessagePack writers 0x57cb520 / 0x57cb780 of
  [RE-005-i3912-validator-set-rmp](../RE-005-i3912-validator-set-rmp/README.md)). First-party code; serde_json is the dependency it calls.
- Issue: 11389 (vendored-crates part p11 list: shape 1afedfcccf, 5 functions, whose nearest-label column in the part list named `Visitor::visit_u8`).
- Claim: 5 complete `.text` FDEs (1,715 bytes, 1,535 raw-equal) equal one compiled 343-byte body outside its relocation fields (observation).
  Registry: shard `research/byte-windows/fp-p11-validator-profile-json.json`.

## Source

`harness/src/main.rs` reuses the source shape of RE-005-i3912-validator-set-rmp (`set.rs`; its `display.rs` is the library crate here):

```rust
let Self { power, validator, signer } = *self;
s.serialize_str(&format!("{power}-{validator}-{signer}"))
```

instantiated for serde_json serializers over `&mut Vec<u8>`, with jemalloc as the global allocator and ThinLTO
(rustc 1.95.0, serde 1.0.229, serde_json 1.0.154).

Two build devices, both needed for the target length (the negative results are in `offline.log`):
- `Tag`, a second string writer through `collect_str`, keeps `format_escaped_str_contents` out of line, so `format_escaped_str` is inlined and
  the infallible `Vec<u8>` write removes the error path (259 -> 321 bytes).
- `grow`, Vec growth for three element layouts in the binary crate, keeps the layout arguments of `RawVecInner::reserve` (321 -> 343 bytes).
These are statements about the build, not claims about the node's source.

## Observed in the target

| Window | Called from | Escapes through |
|---|---|---|
| 0x2699940 | 0x25acb51 (in 0x25ac8f0) | 0x25bf330 |
| 0x2699bc0 | 0x259bef2, 0x259bf32 (in 0x259bd60) | 0x25bf330 |
| 0x3b56ff0 | 0x4652811 (in 0x46525b0) | 0x46708b0 |
| 0x57cb620 | 0x5068ad1 (in 0x5068870) | 0x50a3510 |
| 0x57cb8a0 | 0x507c9b2, 0x507c9f2 (in 0x507c820) | 0x50a3510 |

All five copy the 48-byte profile (one word, two 20-byte fields at +8 and +0x1c), format it with the template at 0x447160
(`{}-{}-{}`) through `alloc::fmt::format_inner` (0x141e3a0), and write it between two quote bytes. The two Display callback slots resolve
(`.rela.dyn`) to 0x44e61c0 (Power) and 0x4301af0 (Address), the same functions as in the MessagePack writer 0x57cb520; `rebuild.py` checks this
for every window. The three `format_escaped_str_contents` callees are already registered serde_json windows.

## Not established

- Which serializer each copy is: `&mut Serializer<&mut Vec<u8>, F>` and `MapKeySerializer` with the compact or pretty formatter all compile to
  the same bytes in the harness (all four instances are 343 bytes). The window labels say so.
- The types of the callers (serialize_entry instances, registered elsewhere) are not identified here.

## Reproduce

```
python3 research/work-items/RE-005-node115-p11-validator-profile-json/rebuild.py              (replay, no build)
python3 research/work-items/RE-005-node115-p11-validator-profile-json/rebuild.py --build DIR  (clean offline build, must reproduce)
python3 tools/run_tests.py --only tests/test_p11_validator_profile_json_115.py
```

The build goes through the fixed path `/tmp/node115-p11-validator-profile-json` (cargo hashes path dependencies into crate names).

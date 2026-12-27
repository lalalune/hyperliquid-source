# RE-001-i3929-trigger-newtype-variant-json-21cea90

Static binary-evidence and clean-room `rustc 1.95.0` reconstruction packet for uncovered **Node #115** (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) FDE **`0x21cea90..0x21cebea` (`346 B`, FDE index `15318`, FDE VA `0xcee9dc`, CIE 0xca6ed8, `LSDA = None`)** — the JSON-side `#[serde(try_from = "TriggerRaw")]` trigger-order newtype-variant deserializer (`VariantDeserializer::newtype_variant_seed` for `TriggerOrder` from `Option<Content>` returning `Result<TriggerOrder, JsonError>`).

Part of **#3929** (`foundation`; cross-referenced with #3923, #3924, #3912, #3906). Static ELF analysis only: no captured binary is executed.

## Direct Caller Provenance & External Witnesses

- **Callers:** Binary-wide scan of `.text` and `.rela.dyn` confirms **0** `E9` tail callers, **0** `.rela.dyn` references, and exactly **1** direct `E8` caller (`0x1ff3296`) inside registered `node115-deps-wave-operations-1ff30a0` (FDE `14531`, `0x1ff30a0..0x1ff3417`, `887 B`).
- **All 6/6 4-byte RIP-relative relocation slots verified:**
  - `+0x01b` (insn `+0x01a`, `R_X86_64_PLT32`): `0x2068600` (direct call `0x2068600`, `node115-deps-wave-operations-2068600`, JSON `TriggerRaw::deserialize`).
  - `+0x068` (insn `+0x066`, `R_X86_64_GOTPCREL`): `0x64e4d00` (GOT `0x64e4d00 -> 0x3be4ba0`, `node115-orderbook-sz-text-3be4ba0`, `parse_px`).
  - `+0x12b` (insn `+0x12a`, `R_X86_64_PLT32`): `0x2e325b0` (direct call `0x2e325b0`, `node115-aw-twap-custom-2e325b0`, `JsonError::custom::<L1Error>`).
  - `+0x13f` (insn `+0x13c`, `R_X86_64_PC32`): `0x642aea8` (`.data.rel.ro 0x642aea8 -> .rodata 0x5e5235`, `&"newtype variant"`, len 15).
  - `+0x146` (insn `+0x143`, `R_X86_64_PC32`): `0x64278d8` (`.data.rel.ro 0x64278d8`, `&str as Expected` vtable, size 16, align 8).
  - `+0x151` (insn `+0x14f`, `R_X86_64_GOTPCREL`): `0x64e0900` (GOT `0x64e0900 -> 0x5c54bd0`, `node115-rmp-json-w13-5c54bd0`, `JsonError::invalid_type`).

## Clean-Room Reconstruction & Verification

The clean-room `#![forbid(unsafe_code)]` zero-dependency `rustc 1.95.0` harness (`harness/ext/src/lib.rs` + `harness/src/lib.rs`, `opt-level = 3`, `overflow-checks = true`, `lto = false`, `codegen-units = 1`, no special LLVM flags) reproduces:

- **Extent:** `346 / 346 B` (`LSDA = None`)
- **Raw byte match:** `323 / 346 B` (`93.35%`)
- **Non-relocation byte match:** **`322 / 322 B` (`100.00%`, `relocation_qualified = True`, `non_relocation_difference_offsets = []`)** across all 6 four-byte relocation fields (`24` relocation bytes).
- **Tamper controls:** `7 / 7` single-byte mutations rejected.

```sh
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3929-trigger-newtype-variant-json-21cea90/harness/Cargo.toml
python3 -B research/work-items/RE-001-i3929-trigger-newtype-variant-json-21cea90/verify.py --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_trigger_newtype_variant_json_21cea90_115.py
(cd research/work-items/RE-001-i3929-trigger-newtype-variant-json-21cea90 && sha256sum -c MANIFEST.sha256)
```

## Honest Scope

All crate, type, field, variant, and function names in `harness/` are clean-room descriptive placeholders grounded in observed layouts (`Option<Content>` niche `0x16`, `Result<TriggerRaw, JsonError>` `32 B` with `RawVec` cap niche `0x8000_0000_0000_0000`, `Result<TriggerOrder, JsonError>` `16 B` with `Tpsl` niche `0x02` at `+0x09`, `L1Error` `112 B` `align 16` Ok tag `0x1a2`), wire strings (`"newtype variant"`), and call edges, not recovered private identifiers. Caller FDE and all registered callees remain outside this packet. This packet registered no window itself. The registry has the function as `node115-orderbook-trigger-newtype-21cea90` (component orderbook, probable: it fills the fields of `Trigger`). Compiled bytes are stored as plain UTF-8 hex (`body.hex`).

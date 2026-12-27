# RE-001-i3929-trigger-newtype-variant-579c740

Static binary-evidence and clean-room `rustc 1.95.0` reconstruction packet for uncovered **Node #115** (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) FDE **`0x579c740..0x579c8f3` (`435 B`, FDE index `109090`, FDE VA `0xf8ea5c`, CIE 0xca6ed8, `LSDA = None`)** — the `#[serde(try_from = "TriggerRaw")]` trigger-order newtype-variant deserializer (`VariantDeserializer::newtype_variant_seed` for `TriggerOrder` from `Option<Content>`).

Part of **#3929** (`foundation`; cross-referenced with #3923, #3924, #3912, #3906). Static ELF analysis only: no captured binary is executed.

## Direct Caller Provenance & External Witnesses

- **Callers:** Binary-wide scan of `.text` and `.rela.dyn` confirms **0** `E9` tail callers, **0** `.rela.dyn` references, and exactly **1** direct `E8` caller (`0x569a75c`) inside registered `node115-deps-wave-operations-569a550` (FDE `108703`, `0x569a550..0x569a9e7`, `1,175 B`).
- **All 9/9 4-byte RIP-relative relocation slots verified:**
  - `+0x022` (insn `+0x021`, `R_X86_64_PLT32`): `0x56f0e90` (direct call 0x56f0e90 (node115-deps-wave-operations-56f0e90, TriggerRaw::deserialize)).
  - `+0x073` (insn `+0x071`, `R_X86_64_GOTPCREL`): `0x64e4d00` (GOT 0x64e4d00 -> 0x3be4ba0 (node115-orderbook-sz-text-3be4ba0, parse_px)).
  - `+0x142` (insn `+0x141`, `R_X86_64_PLT32`): `0x4891cf0` (direct call 0x4891cf0 (node115-dcopy-4891cf0, RmpError::custom::<L1Error>)).
  - `+0x156` (insn `+0x153`, `R_X86_64_PC32`): `0x64af230` (.data.rel.ro 0x64af230 -> .rodata 0x931bcd (&"newtype variant", len 15)).
  - `+0x162` (insn `+0x15f`, `R_X86_64_PC32`): `0x64ac240` (.data.rel.ro 0x64ac240 (&str as Expected vtable, size 16, align 8)).
  - `+0x17b` (insn `+0x178`, `R_X86_64_GOTPCREL`): `0x64dfed0` (GOT 0x64dfed0 -> 0x5c4f380 (node115-w3-thinlto-vendored-crates-5c4f380, Unexpected::fmt)).
  - `+0x191` (insn `+0x18e`, `R_X86_64_PC32`): `0x57a6f70` (dso_local 0x57a6f70 (node115-upper-twin-57a6f70, <&dyn Expected as Display>::fmt)).
  - `+0x19d` (insn `+0x19a`, `R_X86_64_PC32`): `0x44f07a` (.rodata 0x44f07a (compact fmt::Arguments template "invalid type: {}, expected {}")).
  - `+0x1aa` (insn `+0x1a9`, `R_X86_64_PLT32`): `0x4892290` (direct call 0x4892290 (node115-ser-w14-4892290, RmpError::custom::<fmt::Arguments>)).

## Clean-Room Reconstruction & Verification

The clean-room `#![forbid(unsafe_code)]` zero-dependency `rustc 1.95.0` harness (`harness/ext/src/lib.rs` + `harness/src/lib.rs`, `opt-level = 3`, `overflow-checks = true`, `lto = false`, `codegen-units = 1`, no special LLVM flags) reproduces:

- **Extent:** `435 / 435 B` (`LSDA = None`)
- **Raw byte match:** `405 / 435 B` (`93.10%`)
- **Non-relocation byte match:** **`399 / 399 B` (`100.00%`, `relocation_qualified = True`, `non_relocation_difference_offsets = []`)** across all 9 four-byte relocation fields (`36` relocation bytes).
- **Tamper controls:** `7 / 7` single-byte mutations rejected.

```sh
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3929-trigger-newtype-variant-579c740/harness/Cargo.toml
python3 -B research/work-items/RE-001-i3929-trigger-newtype-variant-579c740/verify.py --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_trigger_newtype_variant_579c740_115.py
(cd research/work-items/RE-001-i3929-trigger-newtype-variant-579c740 && sha256sum -c MANIFEST.sha256)
```

## Honest Scope

All crate, type, field, variant, and function names in `harness/` are clean-room descriptive placeholders grounded in observed layouts (`Option<Content>` niche `0x16`, `Result<TriggerRaw, RmpError>` `40 B`, `Result<TriggerOrder, RmpError>` `32 B` Ok tag `0x09`, `L1Error` `112 B` `align 16` Ok tag `0x1a2`), wire strings (`"newtype variant"`, `"invalid type: {}, expected {}"`), and call edges, not recovered private identifiers. Caller FDE and all registered callees remain outside this packet. This packet registered no window itself. The registry has the function as `node115-orderbook-trigger-newtype-579c740` (component orderbook, probable: it fills the fields of `Trigger`). Compiled bytes are stored as plain UTF-8 hex (`body.hex`).

# RE-001 #3922 · Node #115 `evm-rpc` EVM Log MessagePack Serializer (`0x50b4430..0x50b45eb`, `443 B`)

Part of #3922 (`evm-rpc`; cross-referenced with #3917 `action-wire`, #3918 `evm`, and #3929 `deps-wave-alloy-serde`).

- **Target binary:** `artifacts/node/115/hl-node` (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), static ELF analysis only (never executed).
- **Target FDE:** `0x50b4430..0x50b45eb` (`443 B`, FDE index `99349`, FDE VA `0xf4eabc`, `CIE 0xca6ed8`, `LSDA = None`).
- **Direct caller provenance:** Binary-wide scan confirms `0` `E9` tail callers, `0` `.rela.dyn` references, and exactly `3` direct `E8` call sites (`0x52da9d3`, `0x52daae0`, `0x52daba0`) inside registered FDE `103294` (`0x52da7f0..0x52dac5a`, `1,130 B`, `node115-deps-wave-alloy-serde-52da7f0`).

## Clean-Room Reconstruction & Comparison

The `#![forbid(unsafe_code)]` zero-dependency `rustc 1.95.0 (59807616e 2026-04-14)` harness in `harness/src/lib.rs` and `harness/src/main.rs` (built offline with `opt-level = 3, lto = "thin", codegen-units = 16`, compiled bytes stored as plain UTF-8 hex in `body.hex`) reproduces:

- **Extent:** exact `443 / 443 B`, `LSDA = None`
- **Raw byte equality:** `413 / 443 B` (`93.23%`)
- **Non-relocation equality:** **`407 / 407 B` (`100.00%`)**, `relocation_qualified = true`, `non_relocation_difference_offsets = []`
- **External witnesses (`9/9` 4-byte RIP-relative slots verified — all 6 target callees registered):**
  - `+0x061` (`R_X86_64_PLT32`): `0x57ceba0` (`node115-rmp-encode-57ceba0`, MessagePack array-length encoder for tuple mode)
  - `+0x080` (`R_X86_64_PC32`): `.rodata 0x91b3d8` (`"address"`, len `7`)
  - `+0x08d` (`R_X86_64_PLT32`): `0x57cf860` (`node115-rmp-encode-57cf860`, MessagePack string key writer for `"address"`)
  - `+0x0a1` (`R_X86_64_PLT32`): `0x4e2e850` (`node115-evm-blockw-4e2e850`, EVM address field serializer)
  - `+0x0bd` (`R_X86_64_PC32`): `.rodata 0x45a158` (`"data"`, len `4`)
  - `+0x0ca` (`R_X86_64_PLT32`): `0x57cf860` (`node115-rmp-encode-57cf860`, MessagePack string key writer for `"data"`)
  - `+0x0de` (`R_X86_64_PLT32`): `0x5ae4880` (`node115-i3917-logdata-5ae4880`, EVM `LogData` field serializer)
  - `+0x162` (`R_X86_64_PLT32`): `0x5963650` (`node115-coll-w12-5963650`, `RawVecInner::finish_grow` for `try_reserve(1)` -> `OutOfMemory` `0x2600000003`)
  - `+0x1ad` (`R_X86_64_PLT32`): `0x5963a10` (`node115-coll-w12-5963a10`, `RawVecInner::do_reserve_and_handle` for `extend_from_slice(&[0x82])`)

## Honest Scope & Gates

All crate, type, field, and function names in `harness/src/lib.rs` and `harness/src/main.rs` are clean-room descriptive placeholders grounded in observed offsets, wire bytes (`0x82`), `.rodata` string keys (`"address"`, `"data"`), and call edges, not recovered private identifiers. Caller FDE `0x52da7f0` and the six registered callees remain outside this packet. No window is registered in `research/byte-windows.json` (or `research/byte-windows/*.json`), no existing or pinned file is modified, and no captured binary is executed.

## Offline Verification

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-001-i3922-evm-rpc-log-rmp-ser-50b4430
cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
python3 -B "$p/verify.py" --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_evm_rpc_log_rmp_ser_50b4430_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

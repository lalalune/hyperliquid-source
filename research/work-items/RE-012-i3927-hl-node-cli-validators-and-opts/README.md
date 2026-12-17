# RE-012 — Node #115 `node/src/hl_node.rs` CLI option parser, validator closures, and string helper (9 FDEs, 3,301 B)

Component: `node-runtime` (issue `#3927`)
Target binary: `artifacts/node/115/hl-node` (Linux x86-64 ELF, 105,896,032 bytes)
Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
`.text` section: VA `0x1419300`, file offset `0x1418300` (delta `-0x1000`).

## Scope

This packet establishes 100% relocation-qualified compiled-byte identity for **9 previously unmatched first-party `node/src/hl_node.rs` `.text` FDEs (`3,301` bytes)** using independently authored clean-room Rust compiled offline with `rustc 1.95.0 (59807616e 2026-04-14)`, zero external crate dependencies, and zero byte transplantation. All reconstructed first-party logic (`node_lib.rs`, `hl_deps.rs`, `driver.rs`) enforces `#![forbid(unsafe_code)]`; only the minimal 28-line `GlobalAlloc` adapter (`jem_shim.rs`) implements the required unsafe `GlobalAlloc` trait matching `tikv-jemallocator` 0.6.0's `_rjem_je_malloc`/`_rjem_je_sdallocx` lowering.

## Matched FDEs (9/9, 0 non-relocation byte diffs)

| # | Window ID | VA Range | File Offset | Size (B) | Raw Equal (B) | Relocs | Non-Reloc Diffs | Semantics |
|---|---|---|---:|---:|---:|---:|---:|---|
| 1 | `node115-fp-i3927-hl-node-parse-non-validator-opts-564d390` | `0x564d390..0x564d6d8` | `0x564c390` | 840 | 683 | 42 | 0 | `parse_non_validator_opts` (`hl_node.rs:57..58`): 12 boolean flags, optional `write-user-clearinghouse-states`, and `replica-cmds-style` |
| 2 | `node115-fp-i3927-hl-node-validator-chain-564df90` | `0x564df90..0x564e0e9` | `0x564cf90` | 345 | 322 | 7 | 0 | `clap` validator closure for `Chain` (`Local`/`Sandbox`/`Testnet`/`Mainnet`, `VariantNotFound` error) |
| 3 | `node115-fp-i3927-hl-node-validator-string-564e0f0` | `0x564e0f0..0x564e19b` | `0x564d0f0` | 171 | 150 | 7 | 0 | `clap` validator closure for `String` (`FromStr` alloc+copy+drop returning `Ok(())`) |
| 4 | `node115-fp-i3927-hl-node-validator-u64-56544b0` | `0x56544b0..0x56546c0` | `0x56534b0` | 528 | 477 | 15 | 0 | `clap` validator closure for `u64` (`ParseIntError` Display error) |
| 5 | `node115-fp-i3927-hl-node-validator-node-ip-56546c0` | `0x56546c0..0x56547cc` | `0x56536c0` | 268 | 245 | 7 | 0 | `clap` validator closure for `NodeIp` (IPv4 parse + `NodeIpParseError`) |
| 6 | `node115-fp-i3927-hl-node-validator-bool-56547d0` | `0x56547d0..0x5654913` | `0x56537d0` | 323 | 288 | 11 | 0 | `clap` validator closure for `bool` (`true`/`false` + `ParseBoolError`) |
| 7 | `node115-fp-i3927-hl-node-validator-user-5654920` | `0x5654920..0x5654a8d` | `0x5653920` | 365 | 320 | 14 | 0 | `clap` validator closure for `User` (maps `Address` parse failure to `CoreError` variant `0xb3` + `Display` + local `drop`) |
| 8 | `node115-fp-i3927-hl-node-validator-address-5654a90` | `0x5654a90..0x5654bea` | `0x5653a90` | 346 | 308 | 12 | 0 | `clap` validator closure for `Address` (`anyhow::Error` `Display` + vtable drop) |
| 9 | `node115-fp-i3927-hl-node-str-to-owned-5655d60` | `0x5655d60..0x5655dd3` | `0x5654d60` | 115 | 103 | 4 | 0 | Private `str::to_owned` helper called at `0x5654df2`, `0x5654eed`, and `0x5654f17` inside `parse_subcommand` (`0x5654bf0`) |
| **Total** | **9 FDEs** | | | **3,301** | **2,896** | **119** | **0** | |

## Toolchain and Reproduction

- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)`
- Build model: external boundary crate (`hl_deps`) and allocator ABI shim (`jem_shim`) compiled as `rlib` with `-C opt-level=3 -C overflow-checks=yes -C codegen-units=16 -C relocation-model=pic -C embed-bitcode=yes`; first-party `node_lib` compiled as `rlib` with `-C relocation-model=pie -C codegen-units=16 -C embed-bitcode=yes`; linked via `driver` (`--crate-type=bin -C lto=thin -C codegen-units=16 -C save-temps`).
- Offline rebuild & verification:
  ```bash
  PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-i3927-hl-node-cli-validators-and-opts/rebuild.py --self-test
  PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_node_runtime_i3927_hl_node_cli_validators_and_opts_115.py
  (cd research/work-items/RE-012-i3927-hl-node-cli-validators-and-opts && sha256sum -c MANIFEST.sha256)
  ```

## Negative and Corruption Controls (36/36 passed)

`rebuild.py --self-test` verifies 4 independent negative controls on every one of the 9 FDEs (36 checks total):
1. `NC1_bitflip_non_reloc_byte_rejected`: flipping 1 bit in a non-relocation byte rejects `relocation_qualified`.
2. `NC2_truncated_body_rejected`: truncating any candidate body by 1 byte raises `ValueError`.
3. `NC3_shifted_target_va_rejected`: comparing against target VA `+16` bytes rejects `relocation_qualified`.
4. `NC4_corrupted_relocation_offset_rejected`: shifting relocation offsets by `+1` byte rejects `relocation_qualified` or raises `ValueError`.

## Evidence

Change types: non-ui

Proof of change: [records.json](records.json), [bodies.bin](bodies.bin), [rebuild.py](rebuild.py), [offline.log](offline.log), and [MANIFEST.sha256](MANIFEST.sha256) record exact node #115 ELF coordinates, SHA-256 hashes, relocation tables, raw comparison outputs, and 36/36 negative controls for all 9 newly matched first-party `node/src/hl_node.rs` FDEs (`+3,301` bytes). Verified via live offline compilation from [node_lib.rs](node_lib.rs), [hl_deps.rs](hl_deps.rs), [jem_shim.rs](jem_shim.rs), and [driver.rs](driver.rs) plus staged `tools/byte_progress.py::load_coverage` in `tests/test_node_runtime_i3927_hl_node_cli_validators_and_opts_115.py`.

Test results:
- `PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-i3927-hl-node-cli-validators-and-opts/rebuild.py --self-test` -> `SELF-TEST PASS: 9/9 FDEs, 3301 B, 2896 raw-equal B, 119 relocs (476 B), 0 non-reloc diffs, 36/36 negative controls passed`
- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_node_runtime_i3927_hl_node_cli_validators_and_opts_115.py` -> 3/3 OK
- `(cd research/work-items/RE-012-i3927-hl-node-cli-validators-and-opts && sha256sum -c MANIFEST.sha256)` -> all OK

Remaining gaps: this batch leaves the `node-runtime` `identity` gate `false`. Remaining work includes the other unmatched first-party `node/src/*.rs` FDEs (`parse_cli_common`, `AbciLatencySampler::finish_block`, `visor_time_lock`, gossip/connections/startup/runtime functions), peer-relocation placements for raw-equal closure, and the 2 `extent-mismatch` listener bind polls (`0x2a64130`, `0x2b905a0`).

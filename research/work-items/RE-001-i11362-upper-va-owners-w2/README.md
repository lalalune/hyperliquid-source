# RE-001-i11362-upper-va-owners-w2: Upper-VA (>= 0x4000000) unowned and multi-owned FDE resolution

- Component ID: all 23 components, vendored crates, and Rust sysroot (Part of issue #11362, Slice 2)
- Target: Linux x86-64 hl-node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Baseline registry commit: `345ae89ae5a2094778a60e9e8865b0023cb741dd`
- Claim status: static binary-grounded ownership attribution and multi-inventory reconciliation for all upper-VA (`>= 0x4000000`) FDEs left `unknown` or `open` double-claimed by `RE-001-node115-function-owners/owners.py` at the baseline commit. No captured binary execution; no gate flip in `research/progress.json`.
- Scope included: all 135 upper-VA registered `unknown` FDEs (`31,387` B), all 43 upper-VA `open` double-claim FDEs (`205,276` B), and all 106 upper-VA unregistered `unknown` FDEs (`199,878` B) across `.text` frame records (`>= 0x4000000`).
- Scope excluded: lower-VA (`< 0x4000000`) FDEs and Rule 1 derived-code / drop-glue moves (owned by Slice 1), `label and component disagree` review (handled in a separate Slice 2 packet), and full `owners.tsv.gz` LFS regeneration (performed after Slice 1 and Slice 2 land).

## Reproduce

Requires Python 3, `capstone 5.0.7`, the target binary at `artifacts/node/115/hl-node`, and full Git history for `git show <commit>:...`. The binary is read purely as static data and never executed.

```sh
python3 research/work-items/RE-001-i11362-upper-va-owners-w2/resolve_upper.py --check
python3 research/work-items/RE-001-i11362-upper-va-owners-w2/resolve_upper.py --self-test
python3 -m unittest tests/test_i11362_upper_va_owners_w2_115.py
```

## Observations and resolution summary

Running `RE-001-node115-function-owners/owners.py` against `345ae89ae5a2094778a60e9e8865b0023cb741dd` leaves `597` `unknown` FDEs across all `135,313` `.text` FDEs (`241` upper-VA: `135` registered, `106` unregistered) and `43` upper-VA `open` multi-inventory double-claims. This packet resolves them using four binary/registry signals that `owners.py` did not previously consume:

1. **Registry `dependency_identity` & verified copy/template provenance (`upper-registered-unknowns.tsv`)**: `135/135` upper-VA registered `unknown` FDEs (`31,387` B) are resolved (`125 proved`, `10 lead`, `0 unknown`):
   - `38` via explicit `dependency_identity` fields in `research/byte-windows/*.json` (`tokio` 10, `revm_interpreter` 9, `hashbrown` 6, `rmp_serde` 2, `serde_core` 2, `rayon_core` 2, `revm_handler`/`revm_context_interface`/`revm_state`/`serde_json`/`impl_serde`/`primitive_types`/`jsonrpsee_types` 1 each).
   - `53` via verified `same compiled body as ... (0x...)`, `exact copy of ... (0x...)`, and `Rust dependency template from 0x...` provenance (`tracing_core` 26, `anyhow` 12 via `0x14cb600`/`0x14cbc90` + `0x4775a10`/`0x4ecdca0`, `action-wire` 8 via `0x41d1a60`/`0x41d3a50`, `serde_core` 2, `alloy_primitives` 2, `sysroot:core` 2, `alloy_consensus` 1).
   - `24` via verified crate/binary labels (`alloy_eips`, `alloy_consensus`, `reth_chainspec`, `reth_rpc_eth_types`, `jsonrpsee_types`, `lz4_flex`, `rmp_serde`, `serde_core`, `shlex`, `impl_serde`, `sysroot:alloc`, `sysroot:core`).
   - `10` derived serde `__FieldVisitor`/`__Visitor` bodies naming settled types in `type-owners.tsv`, `3` `rmp_serde` serializer generics, and `7` packet-symbol bases (`RE-005-i3912-action-evm-json`, `RE-011-evm-fixed-rmp-3d40650`, `RE-011-evm-pretty-transfer-5af7500`, `RE-002-node115-tokio-tcp-counters-link`).

2. **Upper-VA open multi-inventory double-claims (`upper-double-claims.tsv`)**: `43/43` (`205,276` B) reconciled to a unique owner (`17 proved`, `26 lead`, `0` double-counted):
   - `15` are already registered on `345ae89ae5` (`14` first-party windows under their authoritative component + `1` dependency window `0x56329b0` under `vendored-crates`/`sysroot:core`), leaving only stale entries in the other mapped inventories.
   - `28` unregistered double-claims are reconciled via `.rela.dyn` `R_X86_64_RELATIVE` GOT-slot callers (e.g., `0x4224b30` -> `component:staking` via GOT `0x64e8d08` from `0x3c3b2b0`/`0x3c3c260`/`0x4224130`/`0x422c320` + 3 staking callees; `0x447adf0`/`0x447c7d0`/`0x44896f0` -> `component:dex-registry` via GOT `0x64e7890`/`0x64e6b80`/`0x64e5b40`; `0x4dff980` -> `component:consensus` via GOT `0x64e74f0` + `0x4dc0200`; `0x595c600` -> `component:node-runtime` via GOT `0x64e7470`), workspace Locations (`0x433dc40` -> `crate:alloy_evm`), direct callers (`0x59316a0`/`0x5932490` -> `component:action-dispatch`), masked twins (`0x517af50` -> `component:exchange`), and inlined Locations (`0x5601e50`/`0x5605ee0` `end_block.rs`+`hyper_evm.rs`).

3. **Upper-VA unregistered unknowns (`upper-unregistered-unknowns.tsv`)**: `106/106` (`199,878` B) fully accounted for:
   - **`60` resolved with binary-backed owners** (`22 proved`, `38 lead`):
     - `5` `revm-*` workspace functions (`66,363` B: `0x4320530`, `0x4326360`, `0x432f0d0`, `0x433e7a0`, `0x4345480`) whose Locations all belong to the `revm` workspace crates (`revm_handler`, `revm_inspector`, `revm_context`, `revm_context_interface`, `revm_interpreter`, `revm_bytecode`), plus `2` workspace-inlined-dep functions (`0x5bde030` `revm_bytecode`+`bitvec`, `0x4ec7b10` `indexmap`+`hashbrown`).
     - `10` exact `.rodata` string/field-name matches (`0x432adb0`/`0x43cb2a0` `alloy_consensus::Header`, `0x4784130` `ip_rate_limiter_alert_config` `transport`, `0x5a6cbc0` `node slow abci_state driver` `node-runtime`, `0x448e3b0`/`0x448e890`/`0x44c0660`/`0x44c2730` outcome templates `exchange`, `0x46dd140` `TryFromSliceError`, `0x421af50` `Cloid`).
     - `24` `.rela.dyn` `R_X86_64_RELATIVE` GOT-slot caller resolutions (including `6` additional `impl_outcome_deploy.rs` helpers `0x448d7b0`, `0x448df70`, `0x448ec10`, `0x44c1cf0`, `0x44c2130`, `0x44c2df0`, `0x4224b30` `staking`, `0x4527c00`/`0x45295b0` `assets`, `0x469fe90` `action-dispatch`, `0x4e2bbb0` `consensus`, `0x50fc160` `foundation`, `0x595c600` `node-runtime`, `0x5bcd9f0` `evm`, etc.).
     - `10` cross-band masked twins, `7` 1-hop caller propagations inside the resolved set (`0x4323f10`, `0x4783530`, `0x4e00f10`, `0x5bcf8c0`, etc.), and `2` `rmp_serde` generic helpers.
   - **`46` statically indeterminate with explicit written reasons**: functions with no own panic Location or type literal whose callers genuinely span multiple components/crates or whose only static reference is an anonymous vtable slot (`0x4d99670`, `0x57d1630`) or tied first-party Locations (`0x555d440`, `0x5589950`, `0x558a600`). Per issue #11362, these are NOT guessed.

## Files

| File | Content |
| --- | --- |
| `resolve_upper.py` | Deterministic generator, `--check` verifier, and 5-control `--self-test` |
| `upper-registered-unknowns.tsv` | All 135 upper-VA registered unknowns (`125 proved`, `10 lead`, `0 unknown`) |
| `upper-double-claims.tsv` | All 43 upper-VA open double-claims reconciled to unique owners (`0` double-counted) |
| `upper-unregistered-unknowns.tsv` | All 106 upper-VA unregistered unknowns (`22 proved`, `38 lead`, `46` statically indeterminate with written reasons) |
| `summary.json` | Machine-readable totals bound to target SHA-256 and baseline commit |
| `offline.log` | Exact offline verification and self-test transcript |
| `MANIFEST.sha256` | SHA-256 integrity manifest for all packet files |

## Negative controls and verification

`resolve_upper.py --self-test` enforces 5 fail-closed corruption controls:
1. Lower-VA leak (`< 0x4000000`) rejected.
2. Duplicate `start_va` (double-counting) rejected.
3. Invalid component namespace rejected.
4. `proved` class with empty `resolved_owner` rejected.
5. Empty `evidence` string rejected.

`tests/test_i11362_upper_va_owners_w2_115.py` verifies `MANIFEST.sha256`, exact schema/totals/uniqueness invariants across all 3 TSVs and `summary.json`, all 5 negative controls, and (when `artifacts/node/115/hl-node` is present) exact target ELF FDE bounds, `.rela.dyn` GOT addends (`0x64e8d08 -> 0x4224b30`, `0x64e7db8 -> 0x448d7b0`, `0x64e7458 -> 0x5a6cbc0`, `0x64e7470 -> 0x595c600`), and `.rodata` literals (`ip_rate_limiter_alert_config`, `node slow abci_state driver`, `template already registered`).

## Limitations and next step

- `lead` rows rest on GOT-slot/direct callers, masked twins, or inlined Locations rather than a defining source Location or symbol; they serve as reconciled unique owners until source-level reconstruction proves or refines them.
- Next Slice 2 steps: audit the `label and component disagree` windows, then coordinate with Slice 1 (`@i11362-1`) to fold these verified rules into `RE-001-node115-function-owners` and regenerate the unified 135,313-FDE owner table on latest `main`.

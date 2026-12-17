# RE-001: Node #115 First-Party `vaults` Action and `SubAccount` `serde::Serialize` Reconstruction (Refs #3925)

- **Component**: `vaults` (Issue #3925)
- **Target**: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021`, `-C opt-level=3 -C overflow-checks=yes -C lto=thin`, `#![forbid(unsafe_code)]`, `#[global_allocator] tikv-jemallocator = "=0.6.0"`, `serde = "=1.0.229"`, `serde_json = "=1.0.140"`, `rmp-serde = "=1.3.0"`, `impl-serde = "=0.4.0"`
- **Claim status**: observation + independently authored clean-room Rust rebuild (zero byte transplantation, zero target execution; `vaults.identity` gate remains `false`)

## Summary

> **Credit in this packet (corrected 2026-12-17):** only **4 of the 22** extents are registered
> as `vaults` windows from this packet: the `SubAccount` MessagePack serializers `0x366b850`,
> `0x4d6df50` (412 B) and `0x366b9f0`, `0x4d6e440` (726 B), **2,276 B, relocation-qualified,
> not raw-equal**. The other 18 extents are registered by the action-wire packet as
> `node115-alt-action-serialize-*` and are evidence only here. The 22-FDE table below is the
> verification scope, not the credit.

Reconstructs **22 brand-new, strictly disjoint unmatched first-party `vaults` `.eh_frame` `.text` FDEs (`+8,330 B`)** covering:
- **9 `#[serde(tag = "type", rename_all = "camelCase")]` vault/subaccount action serializers** (`18` FDEs across 2 ThinLTO CGU copies):
  - `CreateVaultAction` (`json_compact_tagged` 2×395 B + `json_pretty_tagged` 2×351 B)
  - `VaultModifyAction` (`json_compact_tagged` 2×297 B)
  - `VaultTransferAction` (`json_compact_tagged` 2×295 B)
  - `VaultDistributeAction` (`json_compact_tagged` 2×274 B)
  - `CreateSubAccountAction` (`json_pretty_tagged` 2×502 B)
  - `SubAccountModifyAction` (`json_compact_tagged` 2×274 B)
  - `SubAccountTransferAction` (`json_compact_tagged` 2×295 B)
  - `SubAccountSpotTransferAction` (`json_compact_tagged` 2×344 B)
- **`SubAccount` MessagePack serializers** (`4` FDEs across CGUs 2 & 3, contiguous with `l1/src/sub_account.rs` and `SubAccountTracker` RMP FDEs `0x366bd60`/`0x366bfa0` and `0x4d6e720`/`0x4d6e850`):
  - `SubAccount` RMP named (`"n"`, `"s"`, `"m"`: 2×412 B at `0x366b850`, `0x4d6df50`)
  - `SubAccount` RMP compact (2×726 B at `0x366b9f0`, `0x4d6e440`)

### Exact Metrics

| Metric | Value |
| --- | ---: |
| Matched complete `.text` FDEs | **22** |
| Total matched bytes | **8,330 B** |
| Raw-equal bytes (unlinked) | **7,372 B** (`88.50%`) |
| Equal non-relocation bytes | **7,314 / 7,314 B** (`100.00%`) |
| Relocation slots / bytes | **254** / **1,016 B** |
| Non-relocation diffs | **0** |
| Relaxations | **0** |
| Double-build `bodies.bin` SHA-256 | `309344197a573bd767f556cd9a2645604eebd0f1d10bc64d53501f09b30a0060` |

### Matched FDE Table

| Window ID | VA Range | Size | Struct | Format | Anchors / Provenance |
| --- | --- | ---: | --- | --- | --- |
| `node115-fp-i3925-vaults-ser-240d010` | `0x240d010..0x240d137` | 295 | `SubAccountTransferAction` | `json_compact_tagged` (c1) | `SubAccountTransferAction`, `subAccountUser`, `isDeposit`, `usd` |
| `node115-fp-i3925-vaults-ser-28fb360` | `0x28fb360..0x28fb4eb` | 395 | `CreateVaultAction` | `json_compact_tagged` (c1) | `CreateVaultAction`, `name`, `description`, `initialUsd`, `nonce`, `maxUsdcFee` |
| `node115-fp-i3925-vaults-ser-28fba30` | `0x28fba30..0x28fbb8f` | 351 | `CreateVaultAction` | `json_pretty_tagged` (c1) | `CreateVaultAction`, `name`, `description`, `initialUsd`, `nonce`, `maxUsdcFee` |
| `node115-fp-i3925-vaults-ser-28fe1c0` | `0x28fe1c0..0x28fe2e9` | 297 | `VaultModifyAction` | `json_compact_tagged` (c1) | `VaultModifyAction`, `vaultAddress`, `allowDeposits`, `alwaysCloseOnWithdraw` |
| `node115-fp-i3925-vaults-ser-290a170` | `0x290a170..0x290a297` | 295 | `VaultTransferAction` | `json_compact_tagged` (c1) | `VaultTransferAction`, `vaultAddress`, `isDeposit`, `usd` |
| `node115-fp-i3925-vaults-ser-290bf80` | `0x290bf80..0x290c092` | 274 | `VaultDistributeAction` | `json_compact_tagged` (c1) | `VaultDistributeAction`, `vaultAddress`, `usd` |
| `node115-fp-i3925-vaults-ser-2914500` | `0x2914500..0x29146f6` | 502 | `CreateSubAccountAction` | `json_pretty_tagged` (c1) | `CreateSubAccountAction`, `name` |
| `node115-fp-i3925-vaults-ser-2914700` | `0x2914700..0x2914812` | 274 | `SubAccountModifyAction` | `json_compact_tagged` (c1) | `SubAccountModifyAction`, `subAccountUser`, `name` |
| `node115-fp-i3925-vaults-ser-29193e0` | `0x29193e0..0x2919538` | 344 | `SubAccountSpotTransferAction` | `json_compact_tagged` (c1) | `SubAccountSpotTransferAction`, `subAccountUser`, `isDeposit`, `token`, `amount` |
| `node115-fp-i3925-vaults-ser-366b850` | `0x366b850..0x366b9ec` | 412 | `SubAccount` | `rmp_named` (c2) | `"n"`, `"s"`, `"m"`; CGU neighbors `0x366bd60`, `0x366bfa0` |
| `node115-fp-i3925-vaults-ser-366b9f0` | `0x366b9f0..0x366bcc6` | 726 | `SubAccount` | `rmp_compact` (c2) | Contiguous after `0x366b850`, before `0x366bd60`/`0x366bfa0` |
| `node115-fp-i3925-vaults-ser-4d6df50` | `0x4d6df50..0x4d6e0ec` | 412 | `SubAccount` | `rmp_named` (c3) | `"n"`, `"s"`, `"m"`; CGU neighbors `0x4d6e720`, `0x4d6e850` |
| `node115-fp-i3925-vaults-ser-4d6e440` | `0x4d6e440..0x4d6e716` | 726 | `SubAccount` | `rmp_compact` (c3) | Contiguous after `0x4d6df50`, immediately before `0x4d6e720` |
| `node115-fp-i3925-vaults-ser-4d81800` | `0x4d81800..0x4d81912` | 274 | `SubAccountModifyAction` | `json_compact_tagged` (c2) | `SubAccountModifyAction`, `subAccountUser`, `name` |
| `node115-fp-i3925-vaults-ser-53c4320` | `0x53c4320..0x53c447f` | 351 | `CreateVaultAction` | `json_pretty_tagged` (c2) | `CreateVaultAction`, `name`, `description`, `initialUsd`, `nonce`, `maxUsdcFee` |
| `node115-fp-i3925-vaults-ser-53c4670` | `0x53c4670..0x53c47fb` | 395 | `CreateVaultAction` | `json_compact_tagged` (c2) | `CreateVaultAction`, `name`, `description`, `initialUsd`, `nonce`, `maxUsdcFee` |
| `node115-fp-i3925-vaults-ser-53c4d90` | `0x53c4d90..0x53c4eb9` | 297 | `VaultModifyAction` | `json_compact_tagged` (c2) | `VaultModifyAction`, `vaultAddress`, `allowDeposits`, `alwaysCloseOnWithdraw` |
| `node115-fp-i3925-vaults-ser-53c7670` | `0x53c7670..0x53c7797` | 295 | `VaultTransferAction` | `json_compact_tagged` (c2) | `VaultTransferAction`, `vaultAddress`, `isDeposit`, `usd` |
| `node115-fp-i3925-vaults-ser-53c8df0` | `0x53c8df0..0x53c8f02` | 274 | `VaultDistributeAction` | `json_compact_tagged` (c2) | `VaultDistributeAction`, `vaultAddress`, `usd` |
| `node115-fp-i3925-vaults-ser-53c9970` | `0x53c9970..0x53c9b66` | 502 | `CreateSubAccountAction` | `json_pretty_tagged` (c2) | `CreateSubAccountAction`, `name` |
| `node115-fp-i3925-vaults-ser-53cbc20` | `0x53cbc20..0x53cbd47` | 295 | `SubAccountTransferAction` | `json_compact_tagged` (c2) | `SubAccountTransferAction`, `subAccountUser`, `isDeposit`, `usd` |
| `node115-fp-i3925-vaults-ser-53ce2e0` | `0x53ce2e0..0x53ce438` | 344 | `SubAccountSpotTransferAction` | `json_compact_tagged` (c2) | `SubAccountSpotTransferAction`, `subAccountUser`, `isDeposit`, `token`, `amount` |

## Negative & Corruption Controls

- `22/22` unmasked 1-bit flips fail `byte_progress.compare`
- `22/22` 1-byte FDE truncations raise `ValueError`
- `22/22` `+1`-byte relocation shifts fail
- `2/2` structurally identical non-vault 502 B decoys (`0x290d480` and `0x53c9500`, `RegisterReferrerAction`) are explicitly rejected by the `.rodata` anchor check

## Reproduce & Verify

```sh
(cd research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize/verify.py --self-test --stage-check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_vaults_i3925_action_and_subaccount_serialize_115.py
```

## Registration (2026-12-17)

The 22 windows were verified here but never registered. Since then the action-wire packet
registered 18 of the same extents as `node115-alt-action-serialize-*` (component
`action-wire`). `register.py` registers only records whose extent no other registered window
holds: the 4 `SubAccount` MessagePack serializers `0x366b850`, `0x4d6df50` (412 B) and
`0x366b9f0`, `0x4d6e440` (726 B), 2,276 B, relocation-qualified (not raw-equal). The other 18
stay evidence only. Output of `verify.py --self-test` and `register.py` on that date:

    VERIFIED RE-001-i3925-vaults-action-and-subaccount-serialize: 22/22 vaults FDEs, 8,330 B total, 7,372 raw-equal B, 7,314/7,314 non-reloc B equal (100.00%), 254 relocs (1016 B), 0 non-reloc diffs, negative_controls={'bit_flips_rejected': 22, 'truncations_rejected': 22, 'reloc_shifts_rejected': 22, 'decoys_rejected': 2}
    4 unclaimed of 22 records: 4 added, 0 replaced

## Rebuild and relocation destinations (review follow-up, 2026-12-17)

An audit found that the registration above rested on `--self-test` (which only reads the
committed `bodies.bin`) and that the 50 relocation fields of the 4 credited windows named no
destination. `rebuild_check.py` addresses both points; its full output is in `offline.log`.

Observed:
- Two fresh `cargo +1.95.0 build --release --offline --locked` builds of `harness/`
  (rustc 1.95.0 59807616e, LLVM 22.1.2, cargo 1.95.0 f2d3ce0bd) each matched 22/22 records,
  every rebuilt body equals the committed `bodies.bin` byte for byte, and the two builds are
  byte-identical (bodies sha256 `309344197a57...`).
- All 50 relocation fields of the 4 credited windows resolve (`relocation_destinations.json`):
  harness symbol from the object RELA entry, the #115 destination from the target field, GOT
  slots followed through `.rela.dyn` `R_X86_64_RELATIVE`. The 6 rodata fields reference the
  same constants (`n`, `s`, `m`) in both copies. Within each window every harness symbol maps
  to exactly one #115 destination (50/50 consistent).
- Callee sizes are recorded as an observation, not a check: see the per-window
  `callee sizes equal` lines in `offline.log`. The compact copies call `write_str` (532 B),
  `do_reserve_and_handle` (142 B) and `to_hex_raw` with mostly equal sizes; in the named copies
  the `rmp::encode` callees differ in size (for example `write_map_len` 713/735 B in the node vs
  670 B in the harness). Those callees are not credited; the claim stays caller-body
  relocation-qualified only.

Reproduce: `python3 research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize/rebuild_check.py`
(about 40 s; needs the pinned crates in the local cargo cache) and
`python3 tools/vaults_registry_i3925.py --overlaps` (prints 0 overlaps).

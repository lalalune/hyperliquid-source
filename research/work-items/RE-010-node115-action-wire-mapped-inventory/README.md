# RE-010 Node #115 Unified `action-wire` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `action-wire` (Issue #3912)
- **Claim status:** Observation for all `.eh_frame` FDE extents, `.data.rel.ro` `Location` records, `.rodata` literals and jump tables, instruction anchors, and static `E8` call xrefs. Supports the `action-wire` `mapped` gate only (`total_function_windows` for `identity` stays `null` pending attribution of the 1,160 distinct uncompared outbound callees).

## Purpose (Closes Dec 11 `mapped` Review Objections)

The December 11 review rated `action-wire` `mapped` only `partially_supported` because the 21-FDE closure (`RE-010-node115-action-wire-closure`) relied primarily on 15 panic-`Location` FDEs plus 6 supporting FDEs — of which 2 (`0x44e5db0` `alloc::slice::Concat::concat` and `0x1680500` `core::fmt::write`) are foundation library bodies — omitting the broader `l1/action/*` and `l1/action_delayer.rs` function surface and the 3 path-dependency crates used by `src/action-wire`.

This unified packet closes every `mapped` objection against the pinned `#115` ELF:
1. Reconciles all **19** genuine action-wire closure FDEs (15 Location FDEs across all 5 observed `l1/src/action/*.rs` files + 4 supporting FDEs `0x36c3180`, `0x2bce570`, `0x46ef710`, `0x169e950`) while **explicitly auditing and excluding** the 2 foundation library bodies (`0x44e5db0`, `0x1680500`).
2. Incorporates all **3,938** registered `node115` `action-wire` byte-windows (`fp-action-wire.json` + inline, 0 extent mismatches) covering 92-variant action deserializers/serializers, EIP-712 struct hashes & `encode_eip712` digests, standalone (`0x36c2050`) and multisig payload (`0x36c3180`) signer dispatchers, direct L1 signer (`0x36aadf0`), recovery collector (`0x3713300`), 418-tag error Display (`0x46ef710`), and `UserOutcome` executors.
3. Incorporates all **178** `#115` FDEs cited across all 14 `action-wire` `implementation_paths` plus all 3 path-dependency crates flagged in Dec 11 (`src/l1-shared`, `src/node115-action-msgpack-identifier`, `src/node115-vault-address`), contributing **79** additional unregistered FDEs.
4. Captures all **858** strictly `action-wire`-bracketed residual `.eh_frame` FDEs, verifies all **7** `.rodata` jump tables (**970** arms), all **13** `.data.rel.ro` `Location` records, all **5** `.rodata` literals (incl. `ActionDelayer` and `DelayedAction`), all **6** genuine instruction anchors, and static `E8` call-graph xrefs.

## Unified Binary-Verified Inventory

| Metric | Count |
| --- | ---: |
| Legacy closure genuine `action-wire` FDEs | 19 |
| Legacy closure excluded `foundation` library FDEs (`0x44e5db0`, `0x1680500`) | 2 |
| Registered `action-wire` byte-windows at snapshot (0 extent mismatches) | 3,938 |
| `src/`-cited `action-wire` FDEs (14 implementation + 3 path-dep crates; 79 unregistered) | 178 |
| Strictly `action-wire`-bracketed residual `.eh_frame` FDEs | 858 |
| **Unified distinct `#115` `.eh_frame` FDEs** | **4,875** |
| **Unified `.text` span** | **4,239,495 B** |
| Verified `.data.rel.ro` `Location` records | 13 |
| Verified `.rodata` literals / jump tables (arms) / instruction anchors | 5 / 7 (970) / 6 |
| Static `E8` call edges internal to unified set | 4,375 |
| Distinct uncompared outbound `E8` callees | 1,160 |

## Verified `.rodata` Jump Tables

| Table | `.rodata` VA | Entries | Target FDE |
| --- | --- | ---: | --- |
| `standalone_signer_92` | `0x79a9f0` | 92 | `0x36c2050..0x36c2f99` (3,913 B) |
| `multisig_payload_signer_92` | `0x79b120` | 92 | `0x36c3180..0x36c5348` (8,648 B) |
| `action_serializer_1_92` | `0x60974c` | 92 | `0x2bce570..0x2bd0ee5` (10,613 B) |
| `action_serializer_2_92` | `0x79a0cc` | 92 | `0x36b3f80..0x36b68fd` (10,621 B) |
| `action_serializer_3_92` | `0x914824` | 92 | `0x4d84400..0x4d86d76` (10,614 B) |
| `action_serializer_4_92` | `0x914994` | 92 | `0x4d86d80..0x4d896f6` (10,614 B) |
| `error_display_418` | `0x7d8c1c` | 418 | `0x46ef710..0x46f312f` (14,879 B) |

## Reproduce & Verify

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-010-node115-action-wire-mapped-inventory/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_action_wire_mapped_inventory_115 -v
(cd research/work-items/RE-010-node115-action-wire-mapped-inventory && sha256sum -c MANIFEST.sha256)
```

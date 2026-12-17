# RE-001 Node #115 Unified `vaults` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `vaults` (Issue #3925)
- **Claim status:** Observation for all `.eh_frame` FDE extents, `.rodata` literals/constants, instruction anchors and static `E8` call edges. Supports the `vaults` `mapped` gate only. `total_function_windows` for `identity` stays null: bracketed residual FDEs are *uncompared and ownership is not claimed* (`bracketed` = lies between two consecutive vaults-attributed FDEs with no other registered owner; inference only), and uncompared outbound callees are unattributed.

## Purpose (closes the Dec 11 / #356 `mapped` gap)

The Dec 11 review rated `vaults` `mapped` only partially supported because the 20-FDE closure (`RE-007-node115-vaults-closure`: 5 panic-`Location` FDEs + 15 business FDEs, 32,641 B) omitted every other registered `vaults` window, the non-panicking vault/sub-account handlers cited by the implementation crates, and the residual FDEs interleaved between them. This packet reconciles all of them against `.eh_frame`.

## Unified binary-verified inventory

| Metric | Count |
| --- | ---: |
| Closure FDEs (`RE-007-node115-vaults-closure`) | 20 |
| Registered `vaults` byte-windows at snapshot | 198 |
| #115 FDEs cited by `src/vaults` & sibling `vaults` implementation paths (unowned or vaults-owned) | 39 |
| Bracketed residual uncompared FDEs (ownership unclaimed) | 14 |
| **Unified distinct #115 `.eh_frame` FDEs** | **238** |
| **Unified `.text` span** | **149,511 B** |
| FDEs outside the two Location ranges (`0x44a9430..0x44b04b6`, `0x366a620..0x366b4f9`) | 219 |
| Dec 11 unreferenced FDEs + `checked_ratio` present (8) | all true |
| Static `E8` edges internal to unified set | 50 |
| Distinct uncompared outbound `E8` callees | 65 |

The 7 Dec 11 unreferenced FDEs (`0x44ab020`, `0x44ac610`, `0x44acdc0`, `0x366aca0`, `0x366af60`, `0x366b040`, `0x44ad030`) are all real #115 FDEs and members of the closure set. Binding them to Rust behavior (`behavior` gate) is a separate packet.

## Outbound call graph

Static `E8` calls leaving the unified set reach registered windows in: `{"abci": 1, "action-dispatch": 13, "action-wire": 8, "assets": 5, "dex-registry": 12, "evm": 6, "exchange": 1, "fees": 1, "foundation": 372, "l1-shared": 2, "node-runtime": 2, "orderbook": 2, "staking": 1}`.

## Reproduce & verify

```sh
python3 research/work-items/RE-001-node115-vaults-mapped-inventory/verify.py --self-test
python3 -m unittest tests.test_vaults_mapped_inventory_115
```

Five negative controls are rejected: corrupted FDE end, unknown VA outside `.eh_frame`, tampered `.rodata` constant, dropped Dec 11 FDE (`0x44ab020`), wrong `inventory.tsv` SHA-256.

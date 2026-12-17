# RE-001: node #115 per-component identity-gate readiness

- **Task:** RE-001 (#115 function map), audit issue #3929. Cross-component review of the 23 identity gates; no gate is changed.
- **Target:** Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Inputs:** the committed outputs of [RE-001-node115-fde-residual-ledger](../RE-001-node115-fde-residual-ledger/README.md) (registry at `669b7cdf0`, input digests in `readiness.json`) and the gate flags in `research/progress.json` (snapshot SHA-256 `329a2a8a25af1843`...).
- **Claim status:** exact-window counts are observations. Bracketed residual counts are an inference for work selection: an uncompared FDE extent whose nearest exact windows on both sides belong to the same component. The neighbour check in RE-001-node115-neighbour-attribution-test found that attribution right in only 78 of 195 reviewed functions, so these are leads, not denominators.

## Reproduce

```sh
python3 -B research/work-items/RE-001-node115-identity-readiness/readiness.py           # recompute and compare
python3 -B research/work-items/RE-001-node115-identity-readiness/readiness.py --write   # after a ledger refresh
python3 -B -m pytest -q tests/test_identity_readiness_115.py
```

Python standard library only. When `research/progress.json` has changed since the snapshot, the verifier says so and re-checks the ledger-derived columns against the recorded gate flags, so later gate edits do not break it.

## Result

| Component | Gates true (of 4) | Identity | Exact first-party FDE windows | Bytes | Bracketed residual extents (inference) | Bytes | total_function_windows |
| --- | ---: | :---: | ---: | ---: | ---: | ---: | :---: |
| abci | 3 | no | 1,092 | 314,324 | 635 | 463,310 | null |
| action-dispatch | 3 | no | 216 | 194,677 | 65 | 48,847 | null |
| action-wire | 3 | no | 1,447 | 682,812 | 605 | 572,892 | null |
| assets | 3 | no | 283 | 64,374 | 44 | 41,508 | null |
| bridge | 3 | no | 150 | 53,426 | 9 | 9,681 | null |
| consensus | 3 | no | 306 | 114,396 | 224 | 199,957 | null |
| constants | 3 | no | 57 | 34,143 | 1 | 2,800 | null |
| dex-registry | 3 | no | 363 | 186,479 | 42 | 40,035 | null |
| evm | 3 | no | 189 | 58,507 | 30 | 48,623 | null |
| evm-rpc | 3 | no | 25 | 14,779 | 5 | 16,653 | null |
| exchange | 3 | no | 293 | 59,481 | 1 | 1,709 | null |
| fees | 3 | no | 161 | 41,532 | 36 | 50,289 | null |
| foundation | 3 | no | 1,178 | 705,457 | 2,806 | 2,072,619 | null |
| info-api | 3 | no | 179 | 57,514 | 15 | 9,901 | null |
| l1-shared | 3 | no | 95 | 21,623 | 20 | 19,560 | null |
| node-runtime | 3 | no | 126 | 27,935 | 39 | 104,733 | null |
| orderbook | 3 | no | 453 | 123,917 | 159 | 293,933 | null |
| risk | 3 | no | 555 | 122,505 | 105 | 107,338 | null |
| serialization | 3 | no | 84 | 16,881 | 3 | 2,032 | null |
| staking | 3 | no | 428 | 151,546 | 131 | 109,885 | null |
| storage | 3 | no | 88 | 38,025 | 23 | 21,076 | null |
| transport | 3 | no | 99 | 29,943 | 15 | 11,343 | null |
| vaults | 3 | no | 145 | 40,457 | 7 | 13,043 | null |
| **total** | | 0 yes | 8,012 | | 5,020 | 4,261,767 | |

## Gate review (audit)

- All 23 components have mapped, built and behavior set and identity false. 0 of 23 identity gates can be decided now.
- **Missing for every component:** a measured denominator. `total_function_windows` is null for all 23, so no raw-equal or relocation-qualified count can be stated as a share of a declared full scope.
- **Missing for every component:** ownership of the residual. 51,265 FDE extents (50,025,188 B) have no aligned comparison. Only 5,020 of them are bracketed by one first-party component; the rest sit between dependency windows or mixed owners, and the neighbour test shows first-party code among them.
- **Closest to a decision by this measure:** exchange (1 bracketed residual extent, 293 exact windows), constants (1, 57) and serialization (3, 84). They still need a caller/data-backed function inventory that closes their scope. A small bracketed residual does not prove the scope is complete, because members can sit outside first-party brackets.
- **Furthest:** foundation (2,806 bracketed extents, 2.07 MB), abci (635), action-wire (605) and consensus (224).
- **Proposed next step per component:** turn the bracketed extents into an owned list (caller and string/data evidence), add the unowned members found by call-graph closure from the component entry points, and record the resulting count as `total_function_windows`. Then compare.

## Snapshot 3 note (2026-12-17)

The table above is snapshot 2 (registry `669b7cdf0`). At `83a32ff517`, [RE-001-node115-fde-residual-ledger-s3](../RE-001-node115-fde-residual-ledger-s3/README.md)
measures 12,966 first-party exact FDE windows and 38,588 uncompared extents. The bracketed-residual order changed:
exchange went from 1 to 47 extents and action-wire from 605 to 1,339. The closest-to-decision line above therefore
applies to snapshot 2 only. The gate review stands: no identity gate is decidable without a declared function inventory.

## Limits

An FDE is an unwind range, not a proven function boundary. Code without unwind information and data/vtable/relocation identity are outside this table. Exact-window counts include relocation-qualified windows as well as raw-equal ones. Nothing here sets a gate or a denominator.

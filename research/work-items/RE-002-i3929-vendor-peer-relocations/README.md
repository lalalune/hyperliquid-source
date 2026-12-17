# RE-002 · Peer-relocation placements across five RE-002 vendored/sysroot censuses

Issue #3929 (Node #115 acceptance audit — cross-component vendored-dependency relocation closure).
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

Can the held-out peer-template relocation algorithm established in
[RE-002-node115-sysroot-peer-relocations](../RE-002-node115-sysroot-peer-relocations/README.md)
(algorithm script SHA-256 `6bd0b733e96cab7c61f00d928e45947ab4f77e208642e4620ed752bd432e291d`)
plus the unwind-layout local-call rule from
[RE-002-node115-collections-peer-relocations](../RE-002-node115-collections-peer-relocations/README.md)
recover missing PC32/PLT32/GOTPCREL operands across five active RE-002 vendored/sysroot censuses
that already support pinned `prior_candidate` placement recognition (`tools/census_evidence.py:own_placements`)?

Across 1,367 unlinked active dependency windows (236 identical unlinked compiler templates,
348 held-out witness functions, 1,019 peer targets):

| Source RE-002 census | Attempted | Upgraded (`registered`) | Newly 100% raw-equal (`full`) | Bytes in 100% raw-equal FDEs | Raw-equal byte gain |
| --- | ---: | ---: | ---: | ---: | ---: |
| [rmp-serde-json-monomorph](../RE-002-node115-rmp-serde-json-monomorph-census/) | 555 | 545 | 38 | 6,854 | +7,629 |
| [concrete-crates-wave17](../RE-002-node115-concrete-crates-wave17-census/) | 165 | 165 | 8 | 1,449 | +4,104 |
| [revm-alloy-wave18](../RE-002-node115-revm-alloy-wave18-census/) | 202 | 198 | 37 | 6,999 | +1,812 |
| [btree-once-wave2](../RE-002-node115-btree-once-wave2-census/) | 83 | 77 | 15 | 2,342 | +1,273 |
| [chrono-uint-wave18](../RE-002-node115-chrono-uint-wave18-census/) | 14 | 14 | 5 | 601 | +260 |
| **Total** | **1,019** | **999** | **103** | **18,245** | **+15,078** |

- **Relocations placed:** 4,000 exact 4-byte fields (1,061 PC32, 966 PLT32, 1,973 GOTPCREL) out of 5,948 proposed.
- **Unmasked byte equality:** rises from `278,450 / 300,642` to `293,528 / 300,642` (+15,078 bytes; 16,000 fewer relocation-masked bytes).
- **Complete 100% raw-equal FDEs:** 103 complete `.text` FDEs (18,245 bytes) have zero remaining relocations (`relocations: null`).
- **Remaining unplaced fields:** 1,948 relocations covering all 7,114 remaining raw differences; every failed proposal is reverted to its four unlinked compiler zero bytes in `placed.bin` and preserved in `rejected.bin`.
- **Attribution & gates:** All 999 upgraded windows retain their original `dependency` and `component` attribution and preserve the original unlinked record inline under `prior_candidate`. This adds no new `.text` coverage extent, zero first-party credit, and flips no component gate.

## Method, controls, and limits

1. Every source census JSON and `bodies.bin` is authenticated against `evidence_sha256` and verified to match exact `.eh_frame` `.text` FDE bounds in `artifacts/node/115/hl-node`.
2. Templates are grouped strictly by identical unlinked compiler bytes and ordered `(offset, kind, addend)` relocation tuples (restricted to 4-byte PC32=2, PLT32=4, GOTPCREL=9 with four compiler zeroes).
3. Witness partitioning (`partition`), cross-region translation (`proposals`), and unwind-matched local-call carry-over (`near_calls`, `< 4096` bytes with identical FDE lengths) use only held-out witnesses (`witnesses.keys() & peers.keys() == empty`). All 1,019 destination vectors are frozen prior to comparing any peer body against the target binary.
4. **Negative & corruption controls:**
   - Shifting every accepted destination by +8 bytes breaks all `4,000 / 4,000` placed fields (`shifted_fields = 4000`, `shifted_changed_bytes = 4125`).
   - Corrupting one placed byte in each upgraded window fails `tools/byte_progress.compare` under the surviving relocation mask (`tests/test_audit_i3929_vendor_peer_relocations_115.py`).
   - All 916 partial/rejected full-trial bodies are preserved in `rejected.bin` alongside their `trial_difference_offsets`.
5. **Limits:** This is a within-image placement check on existing compiler outputs. It does not identify private generic type parameters, establish whole-program linking, or close the remaining 1,948 unplaced references. All upstream crate licenses recorded in the five source censuses remain unchanged. No captured binary was executed.

## Offline replay

Environment: Linux x86-64, Python 3.14.10, authenticated `artifacts/node/115/hl-node`.

```bash
p=research/work-items/RE-002-i3929-vendor-peer-relocations
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_audit_i3929_vendor_peer_relocations_115.py
```

Raw replay output is recorded in [offline.log](offline.log).

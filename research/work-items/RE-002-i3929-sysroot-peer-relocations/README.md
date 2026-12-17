# RE-002 · Peer-relocation placements across 15 Rust sysroot censuses and packets

Issue #3929 (Node #115 acceptance audit — cross-component Rust `core`/`alloc`/`std` relocation closure).
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

Can the held-out peer-template relocation algorithm established in
[RE-002-node115-sysroot-peer-relocations](../RE-002-node115-sysroot-peer-relocations/README.md)
(algorithm script SHA-256 `6bd0b733e96cab7c61f00d928e45947ab4f77e208642e4620ed752bd432e291d`)
plus the unwind-layout local-call rule from
[RE-002-node115-collections-peer-relocations](../RE-002-node115-collections-peer-relocations/README.md)
recover missing PC32/PLT32/GOTPCREL operands across 15 unlinked Rust sysroot (`rust-core`,
`rust-alloc`, `rust-std`) censuses and foundation-map packets using disjoint held-out peer
witnesses (including 4 read-only outside witness censuses that are never modified)?

Across 868 eligible unlinked sysroot windows (pooled across 2,078 identical unlinked compiler
templates with 10,246 disjoint outside functions, 272 direct witness peers, 241 queried region
translation keys out of 8,164 total, and 1 unwind-matched local call, producing 487 frozen
peer plans):

| Source packet / census | Attempted | Upgraded (`registered`) | Newly 100% raw-equal (`full`) | Bytes in 100% raw-equal FDEs | Raw-equal byte gain |
| --- | ---: | ---: | ---: | ---: | ---: |
| [foundation-map-promotion](../RE-001-node115-foundation-map-promotion/) | 24 | 24 | 11 | 19,942 | +1,682 |
| [foundation-map-lookup](../RE-001-node115-foundation-map-lookup/) | 35 | 35 | 19 | 12,449 | +1,390 |
| [rust-vendor-wave8-census](../RE-002-node115-rust-vendor-wave8-census/) | 41 | 39 | 2 | 434 | +1,380 |
| [foundation-map-helpers](../RE-001-node115-foundation-map-helpers/) | 38 | 38 | 3 | 4,222 | +1,339 |
| [rust-tls-runtime-census](../RE-002-node115-rust-tls-runtime-census/) | 44 | 43 | 13 | 5,805 | +1,197 |
| [rust-vendor-wave7-census](../RE-002-node115-rust-vendor-wave7-census/) | 39 | 35 | 8 | 6,588 | +1,040 |
| [foundation-bucket-run](../RE-001-node115-foundation-bucket-run/) | 13 | 13 | 0 | 0 | +968 |
| [foundation-map-search](../RE-001-node115-foundation-map-search/) | 53 | 53 | 53 | 25,295 | +959 |
| [foundation-map-demotion](../RE-001-node115-foundation-map-demotion/) | 17 | 17 | 9 | 5,470 | +736 |
| [wave13-monomorph-census](../RE-002-node115-wave13-monomorph-census/) | 79 | 79 | 14 | 1,387 | +694 |
| [foundation-map-bulk](../RE-001-node115-foundation-map-bulk/) | 31 | 31 | 2 | 586 | +670 |
| [rust-vendor-wave5-census](../RE-002-node115-rust-vendor-wave5-census/) | 23 | 23 | 6 | 3,768 | +661 |
| [thinlto-wave4-census](../RE-002-node115-thinlto-wave4-census/) | 37 | 26 | 4 | 1,344 | +548 |
| [rust-vendor-wave6-census](../RE-002-node115-rust-vendor-wave6-census/) | 6 | 6 | 0 | 0 | +168 |
| [foundation-map-wide](../RE-001-node115-foundation-map-wide/) | 7 | 7 | 0 | 0 | +150 |
| **Total** | **487** | **469** | **144** | **87,290** | **+13,582** |

By Rust sysroot library:

| Dependency | Attempted | Upgraded (`registered`) | Newly 100% raw-equal (`full`) | Bytes in 100% raw-equal FDEs | Raw-equal byte gain |
| --- | ---: | ---: | ---: | ---: | ---: |
| `rust-alloc` | 295 | 282 | 118 | 79,244 | +10,118 |
| `rust-core` | 95 | 91 | 11 | 5,652 | +1,970 |
| `rust-std` | 97 | 96 | 15 | 2,394 | +1,494 |
| **Total** | **487** | **469** | **144** | **87,290** | **+13,582** |

- **Relocations placed:** 3,603 exact 4-byte fields (541 PC32 including 112/112 cross-region translations, 663 PLT32 including 16/18 translations, 2,399 GOTPCREL) out of 4,574 proposed.
- **Unmasked byte equality:** rises from `245,188 / 262,335` to `258,770 / 262,335` (+13,582 bytes; 14,412 fewer relocation-masked bytes).
- **Complete 100% raw-equal FDEs:** 144 complete `.text` FDEs (87,290 bytes) have zero remaining relocations (`relocations: null`).
- **Remaining unplaced fields:** 971 relocations across the 487 attempted windows covering all 3,565 remaining raw differences; every failed proposal is reverted to its four unlinked compiler zero bytes in `placed.bin` and preserved in `rejected.bin`.
- **Attribution & gates:** All 469 upgraded windows retain their original `dependency` (`rust-alloc`, `rust-core`, or `rust-std`) and `component` attribution and preserve the original unlinked record inline under `prior_candidate`. This adds no new `.text` coverage extent, zero first-party credit, and flips no component gate.

## Method, controls, and limits

1. Every input census/packet JSON and body archive (`bodies.bin` or `rebuilt.hex`) is authenticated against `evidence_sha256` and verified to match exact `.eh_frame` `.text` FDE bounds in `artifacts/node/115/hl-node`.
2. Templates are grouped strictly by identical unlinked compiler bytes and ordered `(offset, kind, addend)` relocation tuples (restricted to 4-byte PC32=2, PLT32=4, GOTPCREL=9 with four compiler zeroes).
3. Witness partitioning (`partition`), cross-region translation (`proposals`), and unwind-matched local-call carry-over (`near_calls`, `< 4096` bytes with identical FDE lengths) use only held-out witnesses (`witnesses.keys() & peers.keys() == empty`). All 487 destination vectors are frozen prior to comparing any peer body against the target binary. All `RE-001-node115-map-function-references` records and anchors and all four read-only witness censuses (`wave20-sysroot-mono`, `wave20-unattributed-a/b`, `collections-monomorph`) are strictly untouched in `research/byte-windows.json`.
4. **Negative & corruption controls:**
   - Shifting every accepted destination by +8 bytes breaks all `3,603 / 3,603` placed fields (`shifted_fields = 3603`, `shifted_changed_bytes = 3688`).
   - Corrupting one placed byte in each upgraded window fails `tools/byte_progress.compare` under the surviving relocation mask (`tests/test_audit_i8597_sysroot_peer_relocations_115.py`).
   - All 343 partial/rejected full-trial bodies are preserved in `rejected.bin` alongside their `trial_difference_offsets`.
5. **Limits:** This is a within-image placement check on existing compiler outputs. It does not identify private generic type parameters, establish whole-program linking, or close the remaining 971 unplaced references. All upstream sysroot licenses recorded in the source censuses remain unchanged. No captured binary was executed.

## Offline replay

Environment: Linux x86-64, Python 3.14.10, authenticated `artifacts/node/115/hl-node`.

```bash
p=research/work-items/RE-002-i3929-sysroot-peer-relocations
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_audit_i8597_sysroot_peer_relocations_115.py
```

Raw replay output is recorded in [offline.log](offline.log).

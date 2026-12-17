# RE-001-i3906-foundation-relocations-wave3

- **Issue:** #3906 (`foundation`)
- **Target:** `hl-node-115` (`SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Upgraded Windows:** `1117` first-party `foundation` windows across `285` masked-body template families (`544,055 B` total span)
- **Zero-Peeking Relocations Placed:** `7,942` (`0` mismatches, `3,749` surviving per-instance relocs honestly retained)
- **Raw-Equal Gain:** `500,330 B -> 530,496 B` (**`+30,166 B`**, `97.51%` raw-equal)
- **Newly 100.00% Raw-Equal Windows:** **`219` windows (`49,884 B`)**
- **Held-Out Disjoint Witnesses:** `513` (`witness_vas ∩ target_vas == ∅`, `0` target `.text` reads during prediction)
- **Placed Bin SHA-256:** `a752ecc5f7d3388aff64c4f430c27ab57e48f16fd88c67233261b9c365067a6e`

## Upgraded Windows by Shard

| Shard | Upgraded Windows |
| --- | ---: |
| `fde-twins-foundation.json` | `506` |
| `fp-foundation.json` | `276` |
| `foundation-vec-drop-variants.json` | `172` |
| `foundation-json-entry-variants.json` | `74` |
| `foundation-dequemap-variants.json` | `27` |
| `foundation-rmp-result-drop-variants.json` | `24` |
| `foundation-l1pair-drop-variants.json` | `23` |
| `integrated-node.json` | `11` |
| `foundation-tokio-cell-variants.json` | `4` |

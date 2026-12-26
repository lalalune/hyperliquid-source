# RE-008 node #115: consensus audited relocation-field placement (wave-2, 14 windows)

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Scope: promotes all 14 remaining relocation-only first-party `consensus` windows (2,544 B, 34 audited 4-byte ELF relocations, 0 TLS relaxations) across 2 shards (`exact-copies.json` 12, `fp-consensus.json` 2) to raw-equal (`placed.bin`), preserving `prior_candidate` on every promoted window.
- Non-relocation bytes modified: 0. New code windows added: 0. `dependency` omitted; `identity` remains `false`.
- Verification: `python3 -B research/work-items/RE-008-node115-agy-consensus-relocation-fields-w2/verify.py --self-test` (pure Python stdlib, 8/8 negative controls rejected).

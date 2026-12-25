# RE-001 node #115: audited relocation-field placement for 83 first-party `vaults` windows

- **Target**: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed statically as data; never executed).
- **Scope**: Promotes all **83** remaining relocation-qualified first-party `vaults` windows (**+137,728 B raw-equal** -> **249/249 = 100.00%** of registered first-party `vaults` windows raw-equal; `vaults` `identity` gate remains `false` in this packet).
- **Method (placed operands)**: Identical to `RE-005-node115-serialization-relocation-fields` and `RE-009-node115-agy-storage-relocation-fields`. Each window starts from its already-registered clean-room rebuilt body (verified 100% equal to node #115 on every non-relocation byte). Every recorded relocation field (2425 total, 0 TLS relaxations) is checked with pure Python stdlib for width=4, valid ELF x86-64 relocation kind, valid x86-64 operand encoding in the rebuilt body, and valid decoded #115 target (`.eh_frame_hdr` FDE start, `.plt` stub, `.rela.dyn` `.got` slot, `.rodata`, `.data.rel.ro`, `.data`, `.bss`). Only those recorded 4-byte operand fields are filled from #115; zero non-relocation bytes are modified. Every promoted window preserves `"prior_candidate"`.

## Audited relocation breakdown (2425 total)

  - `2:.data`: 44
  - `2:.data.rel.ro`: 462
  - `2:.rodata`: 436
  - `2:.text`: 77
  - `4:.plt`: 21
  - `4:.text`: 880
  - `9:.got`: 505

## Artifacts

- `verify.py` — pure-stdlib generator, verifier, and 8 negative corruption controls (`--check`, `--self-test`, `--write`).
- `pre_promotion.json` — exact pre-promotion metadata of all 83 windows.
- `prior_exact_copy_inputs.json` — archived exact-copy inputs (empty; 0 exact-copy windows in this set).
- `placed.bin` — concatenated 137,728 B placed bodies (`sha256`: `0a6b5b6ee5f48051cf6375bc23e51d15938c2ce28e80a28c70c30364bc7cc0af`).
- `records.json` — per-window and per-relocation audit records (`sha256`: `cb16e6bd92f340c9de114804b0954fdac6be35068cc0a7da5f551bd49bbaa7e6`).
- `MANIFEST.sha256` — SHA-256 checksums for every file in this packet.

## Reproduce

```sh
cd research/work-items/RE-001-node115-agy-vaults-relocation-fields
sha256sum -c MANIFEST.sha256
python3 -B verify.py --self-test
```

# RE-010 Node #115: Audited Relocation-Field Placement for First-Party `exchange` Windows

- **Target:** `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `exchange`
- **Promoted windows:** 902 first-party relocation-qualified windows (2,108,580 B -> 100.00% raw-equal across all registered qualified first-party `exchange` windows; 10 unqualified candidate windows and open `exchange` FDEs remain honestly untouched/open; `identity` remains `false`)
- **Audited relocations:** 27,891 4-byte ELF x86-64 relocations (including 32 exact x86-64 ELF TLS psABI §4.2.5 `gottpoff-ie-le` 3-byte register-preserving opcode relaxations validated against `PT_TLS [-0x1180, 0)`); **0 non-relocation bytes modified**.
- **Breakdown by `(kind:section)`:** `{"22:PT_TLS": 32, "2:.data": 42, "2:.data.rel.ro": 3526, "2:.rodata": 5291, "2:.text": 1013, "4:.plt": 247, "4:.text": 14158, "9:.got": 3582}`

## Method & Provenance

Every promoted window begins from its already-registered clean-room rebuilt body (100% byte-equal to Node #115 on every non-relocation byte). `verify.py` (pure Python stdlib; static parsing of `hl-node` only, never executes `hl-node`) independently verifies each recorded relocation's width (`4`), ELF x86-64 type, x86-64 instruction operand encoding (including exact 3-byte `gottpoff-ie-le` relaxations), and decoded Node #115 destination (`.eh_frame_hdr` FDE start, `.plt` stub, `.rela.dyn` `.got` slot, `.rodata`/`.data.rel.ro`/`.data`/`.bss`, or static `PT_TLS` offset), fills only those audited relocation fields into `placed.bin`, and preserves the complete pre-promotion entry under `"prior_candidate"` in every updated shard.

## Verification

```bash
(cd research/work-items/RE-010-node115-agy-exchange-relocation-fields && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-010-node115-agy-exchange-relocation-fields/verify.py --self-test
python3 -B -m unittest -v tests.test_agy_exchange_relocation_fields_115
```

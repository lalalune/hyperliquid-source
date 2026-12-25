# RE-004 #3913 · Audited relocation-field placement for 11 first-party `fees` windows

Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; `hl-node` is never executed.

## Scope & Method

Promotes all **11** remaining relocation-qualified, non-raw-equal first-party `fees`
windows (**3,522 B** total, **46** audited 4-byte ELF x86-64 relocations,
**0** TLS relaxations) across 4 registry shards (`dep-vendored-crates-06.json`,
`exact-copies-differing-callees.json`, `fp-fees.json`, `re-015-i3921-functions-r3d-115.json`) from
normalized-only to raw-equal, bringing `482/482` (`100.00%%`) of registered first-party `fees`
windows to raw-equal (`identity` remains `false`; open `fees` FDE `0x3c10000` remains open).

Each window begins from its already-registered clean-room rebuilt body (verified 100%% equal to
node #115 on every non-relocation byte; the 3 `exact-copy-registration` inputs are also archived in
`prior_exact_copy_inputs.json`). `verify.py` independently audits every 4-byte relocation field
(ELF type in `{2, 4, 9, 22, 41, 42}`, valid x86-64 operand encoding, and valid decoded `#115`
destination in `.eh_frame_hdr`/`.plt`/`.got`/`.rodata`/`.data.rel.ro`/`.data`/`.bss`/`PT_TLS`)
and writes only those audited 4-byte operand fields into `placed.bin`; zero non-relocation bytes
are modified. Every promoted registry entry preserves its full `"prior_candidate"` chain.

## Relocation Breakdown

```json
{
  "2:.data.rel.ro": 19,
  "2:.rodata": 9,
  "2:.text": 3,
  "4:.plt": 2,
  "4:.text": 5,
  "9:.got": 8
}
```

## Verification

```bash
(cd research/work-items/RE-004-node115-agy-fees-relocation-fields && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-004-node115-agy-fees-relocation-fields/verify.py --self-test
python3 -B -m unittest tests.test_agy_fees_relocation_fields_115 tests.test_packet_files_115 -v
```

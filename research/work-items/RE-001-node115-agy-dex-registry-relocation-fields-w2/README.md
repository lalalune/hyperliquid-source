# RE-001 node #115: audited relocation-field placement for `dex-registry` window `0x2beecd0` (Wave 2)

- **Component:** `dex-registry` (issue `#3920`).
- **Target:** Linux x86-64 node `#115`, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never executed.
- **Registry impact:** promotes the sole remaining relocation-qualified `dex-registry` first-party window
  `node115-dcopy-2beecd0` (`0x2beecd0..0x2bef496`, `1,990 B`, differing-callee copy of
  `node115-abci-3923-dec24-vote-step-54cae80`) from relocation-qualified to byte-for-byte raw-equal
  via audited operand placement across its `26` recorded relocation fields.

## Method

Following [RE-001-node115-agy-dex-registry-relocation-fields](../RE-001-node115-agy-dex-registry-relocation-fields/README.md):

- Starts from the already-registered clean-room compiled body archived in `prior_exact_copy_inputs.json`
  (verified `100%` equal to `#115` on every non-relocation byte, `0` non-relocation diffs).
- Every one of the `26` 4-byte relocation fields is independently verified in pure stdlib Python for width `4`,
  valid x86-64 relocation kind (`PC32=2`, `PLT32=4`, `GOTPCREL*=9/41/42`), valid x86-64 operand encoding, and
  valid `#115` destination (`.eh_frame_hdr` FDE start, `.plt`, `.rela.dyn` `.got` slot, `.rodata`, `.data.rel.ro`, `.data`).
- Zero non-relocation bytes are modified.

## Reproduce

```sh
python3 -B research/work-items/RE-001-node115-agy-dex-registry-relocation-fields-w2/verify.py --self-test
(cd research/work-items/RE-001-node115-agy-dex-registry-relocation-fields-w2 && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_agy_dex_registry_relocation_fields_w2_115.py -v
```

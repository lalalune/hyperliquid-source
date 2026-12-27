# RE-007 · Constructor operands of node #115

Part of #3920. Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The full FDE is `[0x4469de0, 0x446a859)`. This packet checks the compiler records of [the constructor](../RE-007-node115-dex-registry-create-perp-dex-4469de0/) and places only its 37 recorded operands. No node or probe executable is run.

## Measurement

| Comparison | Equal bytes |
| --- | ---: |
| Rust 1.95.0 unplaced ThinLTO object | 2,537 / 2,681 |
| Outside the 37 four-byte ELF relocation fields | 2,533 / 2,533 |
| With the reviewed symbol layout | 2,681 / 2,681 |

[The compiler record and placement trace](records.json) separate each relocation's symbol, index, offset, type and addend from the #115 address used for placement. Two fresh builds produced the same object fields, constants, code and unwind records. The ELF reader and the original probe's reader agree. Capstone finds exactly these 37 external operands in 495 instructions. Each compiler placeholder is four zero bytes.

The 25 reviewed addresses in `LAYOUT` come from #115. For each field the verifier computes the signed displacement as the symbol, call destination or GOT slot base plus the compiler addend minus the field's address. It writes that integer to the unplaced Rust body, compares the resulting [placed body](placed.bin) without a mask and retains the original registry row under `prior_candidate`. This follows the repository's [audited operand convention](../RE-001-node115-agy-dex-registry-relocation-fields/). It uses target layout information and gives no evidence that an independent link would select these addresses.

The string accesses at `+0x50e` and `+0x519` must use the same symbol at `0x7d22c3`. Addends +10 and −4 yield a 16-byte tail at `0x7d22d1` and the full 30-byte constant. All five read-only data slices are compared with compiler output. For indirect calls the verifier follows dynamic relocations. For the final direct call at `+0xa74` it also follows the PLT instruction at `0x63f0a50` to the `_Unwind_Resume` jump slot `0x64ee178`.

The [rebuild log](offline.log) records 349 rejected changes to the 25 bases, original annotations, compiled fields, constants and unwind data. The 18 named helper references were verified against registered FDE extents and target digests. This checks their identities as destinations. The probe has stand-in implementations, including the call through `0x64eaaa0` to `0x447edf0`. The latter has no matched window in the checked registry at `39d79e36c663`. No component gate changes.

## Reproduce from the repository root

```sh
python3 -B research/work-items/RE-007-i3920-create-perp-dex-placements/verify.py --rebuild --controls --registry
python3 -B tools/run_tests.py --only tests/test_i3920_dex_constructor_and_unwind_115.py
```

New code is MIT.

# RE-011: second JSON reader of an EVM block

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source gives `0x4212d60`? `RE-011-evm-block-json-22eb590` matched the first copy, `0x22eb590`
(1,032 bytes), and left this 1,020-byte copy open. Its callers are `0x4044ce0` and `0x4519ed0`.

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x4212d60..0x421315c` | 1,020 | 901 | 31 | 0 |

## Observed in the target

- It reads an enum in externally tagged form: one key in braces, or a string. A string always fails, at the latest
  with "unit variant, expected newtype variant". The value is a struct `SealedBlockWire` with `header` and `body`.
- The result goes through the fallible conversion `0x41d5d90`. Its error becomes a JSON error.
- The first copy splits the 872-byte wire result into its tag and payload before the conversion. This copy moves it
  whole and tests the tag afterwards.

## What closed the difference (inferred)

The source is the one of the first copy, `#[serde(try_from = "EvmBlockWire")]` on `EvmBlock`. The wire enum is in a module,
and so in a codegen unit, of its own. Its reader is then inlined at link time only, which leaves the whole move.
`RE-011-evm-hyper-json-1e95b10` had 1,032 bytes here with both types in one module.

## Build

`prepare.py` copies `RE-011-node115-evm-json-readers/harness` and makes four edits: serde_json 1.0.152, the module, the two
retained error drops of `RE-011-evm-block-json-22eb590` (a device; without them one byte differs, `mov` for `lea`),
and the test file. rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 16 codegen units, no other compiler setting.
12, 14, 17 and 20 units give the same body. The lockfile has no registry entries.

```bash
python3 research/work-items/RE-011-node115-evm-block-json-4212d60/verify.py --rebuild
python3 -m unittest tests.test_evm_block_json_4212d60_115
```

## Checks and limits

- Complete `.eh_frame` FDE. Every byte outside relocations is equal.
- 21 operands bind to distinct target addresses. Slots are checked with their RELATIVE values or symbol, and the
  names, the expected-variant text and the two panic locations by content.
- Three executed tests (`checks.rs`) read valid blocks and check ten malformed inputs and a failed conversion.
  The conversion is a stand-in. No node code was executed.
- Eight negative controls are rejected.
- Not compared: unwind data, LSDA and the final linked placement. No callee is credited here.

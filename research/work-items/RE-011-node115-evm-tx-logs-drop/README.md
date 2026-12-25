# RE-011: drop glue of a wire transaction with optional logs

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which type does `0x43566c0` drop? A struct holding the five-variant wire transaction from
`RE-011-evm-tx-wire-176a1f0` and an `Option<Vec<Log>>`.

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x43566c0..0x4356a47` | 903 | 839 | 16 | 0 |

## Observed in the target

- Tags 0 to 3 go through the jump table at `0x7c9ca8`; any other tag takes the fifth arm.
- The fifth arm frees rows of 0x80 bytes. That is the first-party `AuthorizationWire` row. Alloy's
  `SignedAuthorization` takes 0x88 bytes, and a build with it differs there.
- The log list is at +0xe0. It is dropped by `0x4354570`, already matched as
  `Option<Vec<AlloyLog>>` drop glue; `0x3d8e8d0` drops the remaining logs during unwinding.
- Three unwind paths of one function call this body: `0x434ce85`, `0x434cecb` and `0x434cf3f`.

## Inferred

- The names `TxLogs`, `tx` and `logs` are placeholders. Drop glue shows which fields own memory. It
  does not show field names, or plain fields that need no drop.
- Tag order follows the existing wire transaction packet.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 16 codegen units for the harness crate (2 and
4 gave the same body in a trial build). The lockfile has no registry entries. The compared build uses
an allocator shim with undefined `_rjem_*` symbols and no linker; the `run` feature links the same
source with a counting system allocator.

```bash
python3 research/work-items/RE-011-node115-evm-tx-logs-drop/verify.py --rebuild
python3 -m unittest tests.test_evm_tx_logs_drop_115
```

## Checks and limits

- Complete `.eh_frame` FDE. Every byte outside relocations is equal.
- Six operands bind to distinct target addresses. The four jump table entries select the same code
  offsets in the node and in the rebuild.
- 45 executed drops (five variants, three list lengths, three log states) make the expected number of
  frees and leave no live bytes. No node code was executed.
- Eight negative controls are rejected.
- Not compared: unwind data, LSDA and the final linked placement.

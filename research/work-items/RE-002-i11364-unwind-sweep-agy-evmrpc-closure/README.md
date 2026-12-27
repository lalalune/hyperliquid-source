# RE-002 #11364 / RE-011 #3922 · Node #115 `evm-rpc` Unwind Closure Sweep

- **Target:** Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component:** `evm-rpc` (Issue #3922; Pillar 5 unwind closure).
- **Method:** Independent offline `rustc 1.95.0` (`x86_64-unknown-linux-gnu`) compilation of the
  registered `evm-rpc` first-party and dependency reconstruction harnesses, comparing compiled
  `.eh_frame` (CIE, FDE range, CFA instructions, personality) and `.gcc_except_table` (LSDA,
  type table) against node #115 via `tools/unwind_compare_115.py`. Static parsing only; the node
  binary is never executed. No gate is changed by this packet.

## Summary

This sweep closes all **50** remaining uncovered `evm-rpc` function windows on `HEAD`
(`2` first-party + `48` `evm-rpc`-dependency) to `equal` or `padding` (`0` `call-site-ranges`),
bringing total `evm-rpc` unwind coverage to **530/530 (100.00%)**: **193/193** first-party and
**337/337** dependency windows.

| Category | Count | `equal` | `padding` | `call-site-ranges` |
| --- | ---: | ---: | ---: | ---: |
| First-party (`evm-rpc`) | 2 | 2 | 0 | 0 |
| Dependency (`evm-rpc` `dependency != null`) | 48 | 43 | 5 | 0 |
| **Total** | **50** | **45** | **5** | **0** |

- **FDE bytes verified:** `3,712` B
- **LSDA bytes verified:** `2,492` B across `42` LSDAs
- **Source packets referenced:** `31` existing upstream work-item packets under `research/work-items/`
- **Shared JSON edits:** None (`results.tsv` is auto-imported by `tools/unwind_registry.py`).

## First-Party Windows Closed Here (2/2 `equal`)

- `0x2a4c480` (`3,162` B, `RE-011-i3922-code-read-1226`, `eth_getCode` read callback) -> `equal` (`46841c058b84a758`)
- `0x2d087e0` (`4,518` B, `RE-011-i3922-call-request-poll`, `eth_call` request poll) -> `equal` (`e8a277e315bfe523`)

## Reproduce & Verify

```sh
(cd research/work-items/RE-002-i11364-unwind-sweep-agy-evmrpc-closure && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-002-i11364-unwind-sweep-agy-evmrpc-closure/verify.py --self-test
python3 -B -m unittest tests/test_agy_evmrpc_unwind_closure_115.py -v
```

## Limitations

- Covers all 530 currently registered `evm-rpc` windows (`193` first-party + `337` dependency).
  Unregistered `evm-rpc` code windows (`0x17480e0`, `0x2a07040`, `0x2a098b0`) remain open and
  will require unwind records when their code windows land.
- Five dependency records carry the verdict `padding`, where the compiled CFA program matches
  the node #115 CFA program after trimming trailing `DW_CFA_nop` alignment padding (identical
  unwinding semantics, per `RE-002-node115-unwind-comparison`).

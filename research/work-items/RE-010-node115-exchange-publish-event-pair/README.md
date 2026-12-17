# RE-010 Node #115: `exchange` Single-Pair Ledger Event Publisher (`0x55dea90`, `0x55deb20`)

- **Target binary:** `artifacts/node/115/hl-node` (Linux x86-64)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `exchange` (Issue #3919)
- **Compiler:** `rustc 1.95.0` (`edition = 2021`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, 0 external crates)

## Matched FDEs (`2` complete FDEs / `286 B`, `0` extent mismatches)

| Target VA | Size | Equal Non-Reloc Bytes | Relocations Bound | Corruption Controls |
| --- | ---: | ---: | ---: | --- |
| `0x55dea90..0x55deb1f` | 143 B | 119 / 119 (100.00%) | 6 (2 GOT + 4 PLT: `memcpy`, `0x5b6d600`, `0x593cad0`, `0x56265a0`, `_Unwind_Resume`, `panic_in_cleanup`) | 119 instr + 24 operand + 2 slot + 6 sym |
| `0x55deb20..0x55debaf` | 143 B | 119 / 119 (100.00%) | 6 (2 GOT + 4 PLT: `memcpy`, `0x5b6d600`, `0x593be40`, `0x56265a0`, `_Unwind_Resume`, `panic_in_cleanup`) | 119 instr + 24 operand + 2 slot + 6 sym |

## Scope & Limits

- Helper bodies (`push_pair`, `publish_vec`, `EventItem::drop`, `own_unit!`) are calling-convention and CGU-boundary contracts only and receive no credit.
- `exchange` `identity` gate remains `false`.

## Reproduce & Verify

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-010-node115-exchange-publish-event-pair/verify.py
(cd research/work-items/RE-010-node115-exchange-publish-event-pair && sha256sum -c MANIFEST.sha256)
```

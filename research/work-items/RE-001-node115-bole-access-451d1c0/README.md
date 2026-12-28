# RE-001 #3914 · BOLE full access check (`0x451d1c0`)

Component `l1-shared`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what source structure reproduces the unassigned BOLE access check callee `0x451d1c0..0x451d2fe`
(called from `0x2761cd0` and `0x5490660`, previously a stand-in in
[RE-001-node115-bole-three-attempts-with-caps](../RE-001-node115-bole-three-attempts-with-caps/) and
statically interpreted in [RE-001-i3914-bole-access-115](../RE-001-i3914-bole-access-115/))?

| FDE | Bytes | Raw-equal | Relocation bytes | Differing non-relocation bytes |
|---|---:|---:|---:|---:|
| `0x451d1c0..0x451d2fe` | 318 | 307 | 12 | 0 of 306 |

No LSDA / exception table in either target or rebuild (`NO-LSDA`). All 44 bytes of `.eh_frame`
call-frame instructions (`0xecac98`) are byte-equal. All 4 PC32 jump-table entries at `0x7d36f8`
(`0x18`, `0x51`, `0x2a`, `0x38`) and both out-of-line map search callees (`0x35bf460` 146/146 B,
`0x4556410` 308/308 B) match outside relocation fields.

## Findings

- Entry hoists `block_borrow` (`R8 + 0x14a`, Exchange `+0x7ba`) before dispatching `Op` through the
  4-entry PC32 jump table at `0x7d36f8` (`[Borrow, Supply, Repay, Withdraw]`).
- `enabled` at `R8 + 0x14c` (Exchange `+0x7bc`) lowers identically to a two-variant `#[repr(u8)]`
  enum (`Off = 0`, `On = 1`), preserving `cmp BYTE PTR [r8+0x14c], 0x1` on Borrow/Withdraw/Supply
  and `cmp BYTE PTR [r8+0x14c], 0x0; jne +0x18; jmp 0x29` on Repay alongside `0x29: ret`.
- Only a gated `Supply` (`require_supply_liquidity` at `R8 + 0x14b` set) enters the shrink-wrapped
  reserve lookup (`push r14; push rbx; sub rsp, 0x28`), querying `L1Map<u64, Reserve>` at `R8 + 0x58`
  (`Reserve` `0xb0` bytes, liquidity word at `+0x48`) and returning `Ok(())` (tag 13) iff present and
  nonzero, else `Err(Error::E6)` (tag 6).

## Harness and build-flag disclosure

A Cargo workspace with zero external crates (`base`, `hl_l1`, `hl_bin`), `#![forbid(unsafe_code)]`,
built with `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level = 3`, `overflow-checks = true`,
`lto = "thin"`, `codegen-units = 256`.

Build devices (context compensation, not inferred `#115` global flags, per `docs/TOOLCHAINS.md`):
- `RUSTFLAGS="-Cllvm-args=-import-instr-limit=50"` — matches sibling BOLE packets
  (`RE-001-node115-bole-three-attempts-with-caps/verify.py`, `RE-001-i3914-bole-preview-548ebd0`,
  `RE-001-i3914-bole-three-attempt-5491190`, `RE-010-i3919-lending-attempt-callers`). Without it,
  ThinLTO inlines `alloc::collections::btree::search::NodeRef::search_tree` into `allowed`.
- Keepers `keep_insert`, `keep_remove`, `keep_get_mut`, `keep_search` in `base` keep `search_tree`
  and `binary_search_by` shared out-of-line callees.

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log) (`cargo +1.95.0 test --offline --locked -p hl_l1 --lib`
  passes all 512 exhaustive operation/flag/reserve cases; double release rebuild produces 10/10
  identical `.rcgu.o` objects; `tests/test_bole_access_451d1c0_115.py` passes).
- Proof of change: [census.json](census.json) records the full FDE bounds, all 3 checked operands
  (`0x7d36f8`, `0x35bf460`, `0x4556410`), unwind instructions, and comparison metrics. Before: no
  compiled byte window for `0x451d1c0..0x451d2fe`. After: 318/318 bytes matched (306/306
  non-relocation bytes, 0 differences), 44/44 unwind bytes equal, NO-LSDA in both, and all 306/306
  single-bit flips outside relocation fields rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and independently authored Rust only;
  the captured node binary was not executed.

```sh
python3 -B research/work-items/RE-001-node115-bole-access-451d1c0/verify.py
python3 -B -m unittest tests/test_bole_access_451d1c0_115.py -v
```

## Limits

- Relocation fields are verified by decoding the target's operands and checking the jump table and
  callee bodies, not by whole-node linking.
- Type, field, and error variant names are inferred; byte equality does not prove original source
  text.
- `RUSTFLAGS="-Cllvm-args=-import-instr-limit=50"` is a harness context-compensation device, not a
  global node `#115` flag.
- No acceptance gate changes; component `identity` remains `false`.

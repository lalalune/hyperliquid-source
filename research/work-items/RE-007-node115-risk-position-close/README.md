## RE-007 (risk): node #115 position close 0x4201dd0, debit 0x42020f0 and set_table 0x4202c80, rebuilt from source

- **Component**: `risk`. All three were found on the dex-registry part list of issue #3920 (address proximity only). The only direct caller of close is at 0x4476ae3 inside 0x4473d10; debit is called from 0x446e43f and 0x446e9a4 (inside 0x446c200) and 0x4486085; set_table is called from 0x44783a0. 0x4473d10 is the caller that RE-007-node115-iter-settle-pass attributes to risk. Both are siblings of the risk netting writeback 0x42040f0 (RE-007-risk-netting-115) and share its callees.
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The bounds are the complete `.eh_frame` FDEs `0x4201dd0..0x42020ec` (796 B) `0x42020f0..0x4202455` (869 B) and `0x4202c80..0x4202ffc` (892 B).
- **Claim status**: the byte comparison is an observation (`offline.log`). Names, field meanings and the stand-in types are inferences. No gate is flipped.

## Result

The rebuilt `close` is 796 B, the length of the target FDE. 746 bytes are raw-equal; the other 50 lie in the 14 relocation fields (6 calls, 3 GOT panic calls, 5 data references). **0 bytes differ outside relocation fields.** Each field is bound to the destination decoded from the target, and one symbol never maps to two destinations: entry `0x3cd25c0`, `PerpMeta::default_leverage` `0x420adb0`, B-tree `VacantEntry::insert_entry` `0x3708e80`, `VecDeque::insert_mut` `0x4546900`, size update `0x4206f70`, leverage update `0x44831a0`, the strings "Out of bounds access" (`0x7c624d`) and "internal error: entered unreachable code" (`0x7c89f5`), and the `l1/src/perp_meta.rs` unwrap Location `0x64768a8`. Method: masked comparison of an unlinked object; relocation fields are not filled from the target, their destinations are only checked.

| FDE | Bytes | Raw-equal | Reloc fields | Non-reloc diffs | Source |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x4201dd0..0x42020ec` | 796 | 746 | 14 | 0 | `close.rs` |
| `0x42020f0..0x4202455` | 869 | 823 | 13 | 0 | `debit.rs` |
| `0x4202c80..0x4202ffc` | 892 | 846 | 13 | 0 | `table.rs` |

The same build also gives debit: 869 B, 823 raw-equal, 0 non-relocation diffs; its 13 fields bind to the same six callees, the GOT slot `0x64e4ea8` of the quantity alert (`leverage_update_sink::quantity_alert`, a stand-in in another crate), the panic and string data. Control: reading `*amount` after the old value gives 5 differing bytes (the two loads swap).

set_table (added 2026-12-23): 892 B, 846 raw-equal, 0 non-relocation diffs; its 13 fields bind to the six shared callees plus a second `L1Map::entry` instance `0x3cc7880` (the per-table cache) and `0x3f17df0`, the out-of-line `Entry::or_insert_with` instance that runs the cache closure. In `table.rs` that call is the stand-in `cached` (a private `inline(never)` wrapper; a `pub` wrapper is called through the GOT and is 1 B longer) and the closure body is the stand-in `compare_tables`; neither callee is rebuilt or claimed. Keys: the closure must capture `a`, `&row.table` and `b` as three roots (destructure `args` first) so the closure record is {a, table, b} and the two loads follow the entry call; the cached value is tested as `== 1` (a plain bool test gives `cmp byte [rax],0; je`). Control: capturing `args.a`/`args.b` through `args` gives 876 B and 713 differing bytes.

Negative control (in `verify.py`, logged): writing the tag test as one `match` (Isolated arm sets raw_usd, Cross arm is `unreachable`) gives the same length but 3 differing bytes (`cmp dword [rax],1; jne` instead of `cmp byte [rax],0; je`).

## Observed semantics (from the target)

- Arguments: book (rdi; L1Map of 64-byte positions at +0, count at +0x20), asset (rsi), PerpMeta (rdx), optional per-asset totals (rcx), context (r8: 20-byte user, optional notification sink at +0x18).
- `entry(asset)`: on a hit it keeps the old size (+0x10) and divisor (+4); on a miss it builds the default row (default leverage, `asset / 10000 == pdi`, `asset % 10000 < universe.len()`, margin table id at +0x38), inserts it, and old size and divisor are 0.
- When the row size is non-zero it stores 0 to the size and 16 zero bytes to the funding pair (+0x20). It panics (unreachable) when the leverage tag is Cross, else sets `raw_usd` (+8) to 0.
- It calls the size update with `(asset, old size, 0, &book.count, totals, ctx)`, then, if the sink is present and the old divisor is 0 or differs from the current one, the leverage update with a copy of the user, the asset and the divisor.

Debit (0x42020f0), arguments as close plus `cash: &mut i64` (r9) and `amount: &i64` (stack): after the same entry prelude it picks `&mut raw_usd` (+8) when the tag byte is non-zero (Isolated), else `cash`; it reads `*amount`, then the old value, stores `old - amount`, or on overflow calls the GOT alert with (0, Location) and stores the saturating difference; then the size update with the row size and the same leverage notification test as close.

## Modelling assumptions and limits

- The crate is the generated netting writeback crate (`create()` of RE-007-risk-netting-115, which assembles MIT sources of RE-007-risk-netting-update and the RE-004 qty and perp-meta models). `verify.py` only appends `close.rs`, `debit.rs` and `table.rs`, and copies `l1/src/perp_meta.rs` of RE-004-i3908-perp-and-spot-meta-wave2 into the generated crate when `create()` leaves it out (the generated `assets.rs` refers to it by a relative path).
- Build flags are those of the netting packet, including `-Cllvm-args=-enable-gvn-hoist -gvn-hoist-max-depth=4`; without them the same source gives 804 B. The original build options are unknown.
- Only these three bodies are claimed. Callees, the caller 0x4473d10 and the data are not.
- set_table: the cache value type (u8 here) is inferred only from the `== 1` test; it may be a two-variant enum. The argument record {&u8 max, &mut cache, &a, &b, &u32 new_table} (r9) is observed, its meaning is inferred.
- The sibling 0x4203000 (798 B, set leverage: table id, Cross/Isolated switch from a bool, raw_usd kept when staying isolated) is not matched: 13 source forms give 770 to 799 B and the switch block differs. Not registered.
- Nothing from the captured binary was executed.

## Replay

```sh
p=research/work-items/RE-007-node115-risk-position-close
python3 -B $p/verify.py            # rebuild twice and controls; checks bodies.bin and records.json
python3 -B $p/verify.py --check    # committed body against the target only
(cd $p && sha256sum -c MANIFEST.sha256)
python3 tools/run_tests.py --only tests/test_risk_position_close_115.py
```

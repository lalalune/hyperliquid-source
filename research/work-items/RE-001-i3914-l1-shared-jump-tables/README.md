# RE-001 #3914: jump tables of l1-shared windows against rebuilt code

- Component: l1-shared. Issue: #3914 (data and layouts).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: a data comparison for four registered windows. No window, credit or gate change.

## Question

The [data surface packet](../RE-001-i3914-l1-shared-data-surface/README.md) found 19 jump tables in ten l1-shared
windows and left open whether rebuilt source produces the same tables. The windows compare code bytes; a jump
table lives in `.rodata`, and its entries are outside every code window.

## Result

Each table entry is a 32-bit offset from the table to a branch target. [verify.py](verify.py) turns every entry into
an offset from the function start, in node #115 and in a linked rebuild, and compares the lists.

| Window | Function | Tables | Arms | Rebuild | Equal |
| --- | --- | ---: | ---: | --- | --- |
| `0x46f3fc0` | `ChainExt::chain_config` | 1 | 4 | RE-010 action-logic `std_logic` | yes |
| `0x1553730` | `NodeRole` `Display::fmt` | 1 | 4 | RE-007 stream-e2 `lib.rs` | yes |
| `0x1543ce0` | `NodeRole` JSON `visit_str` | 1 | 22 | RE-007 stream-e2 `lib.rs` | yes |
| `0x57c3c90` | `NodeRole` JSON `visit_str` | 1 | 22 | RE-007 stream-e2 `lib.rs` | yes |

The arms are `(94, 25, 71, 48)` for `chain_config` (table `0x7d92d4`, one arm per `Chain` value) and
`(22, 85, 43, 64)` for `Display`. The 22 `visit_str` arms are indexed by string length minus 5: lengths 5, 12, 13
and 26 go to their own compare, every other length to the unknown-variant path at offset 188. Both node copies,
with tables at `0x466ca8` and `0x935158`, have the same arms as the rebuild.

The other six functions, with 15 tables, are already compared by
[RE-008-alt-global-votes](../RE-008-alt-global-votes/README.md): its census counts a `jump-table` operand only
after checking every arm against the object relocations (`census.py` in RE-008-alt-state-decoders). Those are
the three MessagePack decoders `0x1b3e730`, `0x30d1c60` and `0x4975380` (4 tables each) and the agent `Context`
field visitors `0x27409a0`, `0x41fc6d0` and `0x4d62170` (1 each). This packet reads those counts from the
committed census and does not rerun it.

So all 19 tables in the l1-shared windows have a rebuild comparison: 4 here, 15 in RE-008.

## Method and controls

- The rebuilds use the committed sources and the flags of their packets: rustc 1.95.0, `opt-level=3`,
  `overflow-checks=yes`, thin LTO for `std_logic`. The RE-007 object is linked into a shared object with
  `cc -shared` only so that the table entries get resolved; no code is run.
- The probe symbol must have the window length. The table address is the `lea` before the indirect `jmp`, and every
  arm must fall on an instruction boundary of its function.
- The entry count comes from the enum (4 values) or the compare before the jump (22). Entries after them are not
  part of the claim.
- Control: swapping the first two entries of each node table must break the comparison. 4 of 4 are rejected.

## Limits

- Table placement and the order of tables in `.rodata` are not compared, only the arms.
- The 15 RE-008 tables rest on that packet census; this packet checks only that the census lists them.
- Other read-only data of these windows (strings, field lists, `Location` records) is outside this packet.

## Reproduce

```sh
python3 research/work-items/RE-001-i3914-l1-shared-jump-tables/verify.py
python3 -m unittest -v tests.test_l1_shared_jump_tables_115
```

Needs rustc 1.95.0, a C compiler driver for the link, pyelftools and Capstone 5.0.7. Output is in
[offline.log](offline.log).

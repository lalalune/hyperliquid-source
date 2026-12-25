# RE-010: evidence of identity for every action-wire function of node #115 (issue 3912)

- Component: `action-wire`. No gate changes and no registry row changes. Part of #3912.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Snapshot: registry, data windows and unwind ledgers of main a62db8fae4 (2026-12-25).
- Question: for each function that [the binary-decided list](../RE-010-node115-action-wire-binary-inventory/README.md) counts as
  action-wire, which kinds of identity evidence exist, and what is missing?

## Result

5,885 functions, 9,097,883 bytes. **The component is not closed.**

| Evidence | Done | Missing |
| --- | --- | --- |
| Body compared with #115 | 5,879 functions | 6 without a body (151,337 bytes) |
| Body equal without reading #115 | 111 raw-equal functions (27,258 bytes) | 5,768: 4,047 equal only outside relocation fields, 1,690 equal after their fields were filled from #115, 31 equal but with outward operands that no registered record explains |
| Relocation fields sit on an operand that their type allows | 194,844 of 194,844 fields | 0. This does not show that the source names the destination |
| Unwind record compared with a compiled one | 5,672 equal, 17 equal apart from end-of-object padding | 1 differs, 20 have only the table compared, 169 registered functions have no compiled record |
| Called functions with a window | 12,356 of 12,411 distinct | 55, three of them counted functions without a body |
| Referenced data with a window | `.rodata` 8,406 of 8,517, `.data.rel.ro` 2,779 of 2,843, `.data` 5 of 6 | 176 addresses |
| Owner in the registry | 4,856 rows are action-wire without a tag | 1,023 registered rows still have another owner or a dependency tag (`owner` column) |

The six functions without a body: `0x20f00b0`, `0x28cd7a0`, `0x46c6460`, `0x4e11020`, `0x538cd30`, `0x5397b50`.

### Unwind records

This packet adds 209 compiled records that equal #115 ([unwind.jsonl](unwind.jsonl); 114 have an exception table) and 14 other results
([unwind-other.jsonl](unwind-other.jsonl)): 13 equal apart from padding and one that differs. They come from replays of the build commands
of the packets that own the windows, `build` names the packet. A record is kept only if the compiled code equals #115 outside its fields.

`0x44c83f0` (707 bytes) is the one that differs: the code is equal, the program and the exception table are not. The harness gives a table of
another shape, so its source or its surroundings still differ from the node's.

Of the 169 registered functions without a compiled record, 128 have no exception table. For all 128, [frame.py](frame.py) derives the call
frame program of #115 from the code. That is weaker than a compiled record. What supports it: the same rule gives the program of 5,482 of
the 5,672 functions whose compiled record is known to be equal; of the other 190, 88 use `DW_CFA_GNU_args_size`, which is not modelled, 11
have a depth the rule cannot follow, and 91 have a shape it gets wrong. The remaining 41 have an exception table that nothing has compared yet.

The 20 `parts` rows are the payload signer recoveries `0x46e4f20` to `0x46e7b10`. [Their packet](../RE-010-i3912-payload-recovery/README.md)
compared the compiled table with #115, not the program. Its dependency build stops here because blake3 1.7.0 and other locked crates are
not on this machine, and nothing may be downloaded.

### Attempt on 0x20f00b0

The JSON content reader of `MultiSigPayload` compiles to the right length (4,570 bytes) with 70 different bytes outside the fields, all in
offsets 4,223 to 4,497: two landing-pad blocks stand in the other order. The same build gives its MessagePack form `0x20bc850` with no
difference. That holds with 1 and 4 codegen units. With 2, 3, 5 and 6 units, and with other crate hashes at 4 units, both readers get other
lengths. Of six other ways to declare the fields, two change nothing and four give other lengths. No build gave the block order of #115, and
no window is registered.

## Columns of functions.tsv

- `code`: `raw`, equal without a mask; `filled`, equal now, while an earlier registered row was equal only outside its fields, so those bytes
  come from #115; `placed`, equal, with outward operands and no record of how they were made; `fields`, equal outside the fields; `none`.
- `fields`: masked fields of the compiled body before any was filled. `calls`, `got`, `data`, `outward`: operands that leave the function, decoded
  from #115. `compared_operands`: those that are not in a field.
- `unwind`: best result of the committed ledgers, data windows over the unwind sections, and this packet. `frame`: `code` if the rule gives the
  program of #115. `table`: bytes of its exception table.

[callees.tsv](callees.tsv) and [data.tsv](data.tsv) list what the functions call and read, with the owner of the window. `-` means no window.

## Reproduce

```sh
p=research/work-items/RE-010-i3912-action-wire-closing-table
python3 -B $p/close.py              # decodes all functions again, then prints what has moved in the registry since
python3 -B $p/close.py --self-test  # negative controls
python3 -B tests/test_action_wire_closing_table_115.py
```

Needs capstone and Python 3.12. The first command takes about three minutes. `--write` takes a new snapshot. [offline.log](offline.log) holds the output.

## Limits

- The destination of a masked field is read from #115. No column says that the compiled symbol is the function or object found there.
- `raw` rests on what the registry records. A packet that filled fields without saying so shows as `raw` only if the function has no outward operand.
- The list of functions is an input. 680 rows of its `undecided.tsv` can still move the total.
- Calls through registers and vtables are not followed.
- The replays ran on the sources of 2f9dab8622 and 924d73f11e. The stored records are checked against #115, not rebuilt by the test.

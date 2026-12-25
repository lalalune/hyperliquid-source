# RE-002 #11364 elf-layout-data w11: `.gcc_except_table` catch-up (135 tables, 15,545 B)

- Component ID: per table, the owner of the function's registered `.text` window ([summary.json](summary.json))
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation. Part of #11364. No gate is requested. The node is parsed as data and never run.
- Scope included: exception tables that unwind rebuild packets extracted from rustc 1.95.0 objects and checked but
  did not register, at the LSDA address of a registered FDE.
- Scope excluded: tables of open FDEs, every table another shard holds, and any whole-section claim.

## Question

RE-011-i3918-evm-unwind-data-windows and RE-007-i3920-dex-registry-unwind-data-windows register their FDEs.
They also extract the functions' exception tables into `lsda.bin`, but they register only `.eh_frame`. w1 covered
the same gap for RE-002-node115-unwind-data-windows and RE-011-i3922. Which of these tables are still open?

## Result

| Input packet | Tables | Bytes |
|---|---:|---:|
| RE-011-i3918-evm-unwind-data-windows | 101 | see [records.tsv](records.tsv) |
| RE-007-i3920-dex-registry-unwind-data-windows | 34 | |
| **Total** | **135** (119 windows) | **15,545** |

The w1 and sweep inputs are read too. All 34,779 of their other tables are already held by another shard, so they are left out.
None of the 135 tables has a type entry, so every byte is as compiled.

## Method

[register.py](register.py) is the w1 method
([RE-002-i11364-elf-layout-data-w1-lsda](../RE-002-i11364-elf-layout-data-w1-lsda/README.md)), unchanged, with
this packet's folder, shard and window ids. A table is kept when the function's `.text` window still has the
node FDE's extent and the table sits at the LSDA address that the node FDE names. Its type entries, computed again,
must reproduce the input bytes, and the result must equal the node. Kept tables are copied into this packet's
`lsda.bin` as extracted, so later input batches do not move them.

## Verification

```sh
p=research/work-items/RE-002-i11364-elf-layout-data-w11-lsda-catchup
python3 -O -B $p/register.py --check       # committed tables against the node; files, shard and pins reproduce
python3 -O -B $p/register.py --self-test   # 5 w1 corruption controls (the type-entry one on a w1 table)
python3 -m unittest tests.test_elf_layout_data_w11_lsda_catchup
```

[offline.log](offline.log): two imports from scratch with identical digests, `--check`, `--self-test`,
`byte_window_overlaps.py` (exit 0) and the unit test.

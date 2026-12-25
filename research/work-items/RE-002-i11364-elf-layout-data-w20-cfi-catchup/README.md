# RE-002 #11364 elf-layout-data w20: FDE rebuild catch-up for .text windows registered after w15 (37 FDEs + 8 LSDA pointers, 3,304 B)

- Component ID: per FDE, the owner of the function's registered `.text` window ([summary.json](summary.json))
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation. Part of #11364. No gate is requested. The node is parsed as data and never run.
- Scope included: the `.eh_frame` FDE and `.eh_frame_hdr` entry of registered `.text` windows whose FDE no
  shard held at `7eeff11b69` (w14 and w15 shards count as held).
- Scope excluded: FDEs the model refuses or rebuilds differently, LSDA tables, any whole-section claim.

## Result

| Shard | Windows | Bytes |
|---|---:|---:|
| `research/data-windows/elf-layout-data-w20-eh-frame.json` | 62 | 3,008 |
| `research/data-windows/elf-layout-data-w20-eh-frame-hdr.json` | 37 | 296 |

37 FDEs: 30 have an LSDA, and the LSDA pointer of 13 of them comes from layout order. The pointer of the other 17 is left open. Each has its search-table entry.
These new FDEs extend the layout chains, which also establishes 8 LSDA pointers (32 B) that w14/w15 left open: 2 of w14's FDEs
and 6 of w15's (`ptr` rows). w15's `--check` now leaves out pointers held by later shards, and its committed
rows did not change.
They belong to `.text` windows that other slots registered after w15 (`8ce3448dbb`): RE-004 #3908 token rows,
RE-001 info-api i3921 r4, assets, evm raw-tx recovery, five-fo and others ([records.tsv](records.tsv)).

## Method

The model is unchanged. [register.py](register.py) is w15's register.py
([RE-002-i11364-elf-layout-data-w15-cfi-lsda](../RE-002-i11364-elf-layout-data-w15-cfi-lsda/README.md)), and it
loads w15's cfi.py and w14's model. It has its own shards and ids. Its `ptr` rows are w14/w15 LSDA FDEs whose pointer no shard held. The program is rebuilt from the registered `.text` machine code. Every rebuilt byte must equal the
node, which is compared and never copied. A from-scratch import still re-checks the w14/w15 stats: 114 rebuilds
differ and 130 are refused, as in w15.
Of the 68 program mismatches, 26 are `DW_CFA_restore` placements that depend on block order before layout. Another 19 are
`DW_CFA_GNU_args_size` at `ADJCALLSTACKDOWN` positions that the final code does not show. Choosing among
variants by comparing them with the node would copy the node, so these stay open.

## Verification

```sh
p=research/work-items/RE-002-i11364-elf-layout-data-w20-cfi-catchup
python3 -O -B $p/register.py --check       # 45 rows rebuilt again, equal to the node; windows, blobs, pins
python3 -O -B $p/register.py --self-test   # 5 corruptions rejected, uncorrupted control accepted
python3 -O -B $p/register.py --validate    # model accuracy on FDEs of other shards
python3 -m unittest tests.test_elf_layout_data_w20_cfi_catchup
```

[offline.log](offline.log) has two from-scratch imports with equal digests and every check.

## Next

Run this script again (it skips only its own shards) after more `.text` windows land, then run w19.

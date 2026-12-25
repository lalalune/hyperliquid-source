# RE-002 #11364 elf-layout-data w7: `.eh_frame_hdr` search-table catch-up (780 entries)

- Component ID: per entry, the owner of the function's registered `.text` window ([summary.json](summary.json))
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation. Part of #11364. No gate is requested. The node is parsed as data and never run.
- Scope included: `.eh_frame_hdr` search-table entries of FDEs inside registered raw-equal `.eh_frame` windows
  that had no registered entry at `a699144d80`.
- Scope excluded: entries of FDEs that no registered `.eh_frame` window holds (14,770 − 780 = 13,990 open), the
  table header, and any whole-section or whole-ELF claim.

## Result

| Source `.eh_frame` shard | Entries | Windows | Bytes |
|---|---:|---:|---:|
| `research/data-windows/elf-data-core-dec24-w2.json` | 780 | 571 | 6,240 |

Left out: none of the 780 input FDEs. No other registered `.eh_frame` window holds an FDE without an entry.

## Method

[register.py](register.py) is the w5 catch-up
([RE-002-i11364-elf-layout-data-w5-eh-frame-hdr-catchup](../RE-002-i11364-elf-layout-data-w5-eh-frame-hdr-catchup/README.md))
with its own shard and window ids. That script runs the w2 method
([RE-002-i11364-elf-layout-data-w2-eh-frame-hdr](../RE-002-i11364-elf-layout-data-w2-eh-frame-hdr/README.md))
unchanged. An entry is `(initial_location − H, fde_address − H)`. `initial_location` is decoded from the
committed source bytes of the registered `.eh_frame` window, and it must be the start of a registered `.text`
window. The 8 computed bytes must equal the node's slot. Node bytes are compared, never copied.

## Verification

```sh
p=research/work-items/RE-002-i11364-elf-layout-data-w7-eh-frame-hdr-catchup
python3 -O -B $p/register.py --check       # committed entries against the node; files, shard and pins reproduce
python3 -O -B $p/register.py --self-test   # 7 corruption controls rejected, uncorrupted control accepted
python3 -m unittest tests.test_elf_layout_data_w7_eh_frame_hdr
```

[offline.log](offline.log): two imports from the same committed state with the same digests, `--check`,
`--self-test`, and `byte_window_overlaps.py`. The first overlap run lists the w5/#11363 merge-race overlaps. They are
fixed in the w5 packet of the same commit, and the second run exits 0.

## Next

Run this script again after other slots register more `.eh_frame` windows. It picks up their FDEs
automatically. The remaining entries need their FDEs rebuilt first (w3/w4/w6 unwind rebuilds).

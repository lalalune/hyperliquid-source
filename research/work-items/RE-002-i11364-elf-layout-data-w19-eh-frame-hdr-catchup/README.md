# RE-002 #11364 elf-layout-data w19: `.eh_frame_hdr` search-table catch-up (30 entries, 240 B)

- Component ID: per entry, the owner of the function's registered `.text` window ([summary.json](summary.json))
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation. Part of #11364. No gate is requested. The node is parsed as data and never run.
- Scope included: entries of FDEs inside registered raw-equal `.eh_frame` windows that had no registered entry
  at `7eeff11b69` plus w20.
- Scope excluded: entries of unregistered FDEs, and any whole-section claim.

## Result

| Source `.eh_frame` shard | Entries |
|---|---:|
| `research/data-windows/elf-data-core-dec24-w2.json` | 28 |
| `research/data-windows/l1-shared-list-unwind-eh-frame.json` | 2 |

29 windows, 240 B. No input FDE was left out.

## Method

[register.py](register.py) is the w12 catch-up
([RE-002-i11364-elf-layout-data-w12-eh-frame-hdr-catchup](../RE-002-i11364-elf-layout-data-w12-eh-frame-hdr-catchup/README.md))
with its own shard and window ids. It runs the w2 method unchanged: an entry is `(initial_location − H, fde_address − H)`, decoded
from committed source bytes of registered `.eh_frame` windows. The entry must name a registered `.text` window
start and equal the node's slot. Run it after w20 so that w20's own entries are skipped.

## Verification

```sh
p=research/work-items/RE-002-i11364-elf-layout-data-w19-eh-frame-hdr-catchup
python3 -O -B $p/register.py --check
python3 -O -B $p/register.py --self-test   # 7 corruptions rejected
python3 -m unittest tests.test_elf_layout_data_w20_cfi_catchup
```

[offline.log](offline.log) is shared with w20 (see that packet's [offline.log](../RE-002-i11364-elf-layout-data-w20-cfi-catchup/offline.log)).

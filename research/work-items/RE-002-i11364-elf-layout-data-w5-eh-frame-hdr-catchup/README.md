# RE-002 #11364: `.eh_frame_hdr` search-table catch-up for all registered FDEs (Wave 5)

- Target: Linux x86-64 `hl-node` #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- Method: `RE-002-i11364-elf-layout-data-w2-eh-frame-hdr/register.py` applied unchanged to every registered raw-equal `.eh_frame` window in `research/data-windows.json` not yet represented in `.eh_frame_hdr`.
- Claim status: observation. Part of #11364. No gate is requested. The node is read as data and never run.

## Result

**1,763 net-new `.eh_frame_hdr` search-table entries** in **1,314 windows** (**+14,104 B** raw-equal, 0 overlaps):

| Source `.eh_frame` shard | Entries | Bytes |
| --- | ---: | ---: |
| `research/data-windows/elf-data-core-dec24-w2.json` | 1,307 | 10,456 B |
| `research/data-windows/evm-unwind-eh-frame.json` | 353 | 2,824 B |
| `research/data-windows/dex-registry-unwind-eh-frame.json` | 90 | 720 B |
| `research/work-items/RE-012-node115-i3921-snapshot-unwind/candidates.json` | 6 | 48 B |
| `research/data-windows/fp-risk-{tier,writer,holdings,oracle,merge}-115.json` | 7 | 56 B |
| **Total** | **1,763** | **14,104 B** |

Every entry `(initial_location - H, fde_address - H)` decodes `initial_location` strictly from the committed `.eh_frame` source bytes (never from the node) and verifies it matches a registered `.text` window start and equals the node's `.eh_frame_hdr` slot.

## Verification

- `python3 -O -B research/work-items/RE-002-i11364-elf-layout-data-w5-eh-frame-hdr-catchup/register.py --check`
- `python3 -O -B research/work-items/RE-002-i11364-elf-layout-data-w5-eh-frame-hdr-catchup/register.py --self-test` (7/7 corruption controls rejected)
- `python3 -O -B -m unittest tests.test_elf_layout_data_w5_eh_frame_hdr`

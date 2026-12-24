# RE-002 #11364 elf-layout-data w2: `.eh_frame_hdr` entries of rebuilt FDEs

- Component ID: per window, the owner of the function's current `.text` window (mostly `foundation` dependencies)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation. Each registered entry is computed from a rebuilt FDE that is already a registered
  raw-equal `.eh_frame` data window, and from the start of the function's registered `.text` window. It equals the
  node's bytes in the table slot that names that FDE.
- Scope included: the search-table entries for the 102,639 FDE records that
  [RE-002-node115-unwind-data-windows](../RE-002-node115-unwind-data-windows/README.md) (102,463 at `098b1f304d`) and
  [RE-011-i3922-evm-rpc-unwind-data-windows](../RE-011-i3922-evm-rpc-unwind-data-windows/README.md) (176) rebuilt and
  registered.
- Scope excluded: the 12-byte header (version, encodings, `eh_frame_ptr`, FDE count), entries of FDEs that are not
  registered rebuilt data (32,674 entries, 261,392 B), and any whole-section or whole-ELF claim.

RE-002's README left `.eh_frame_hdr` unregistered because most addresses then belonged to functions nobody had
rebuilt. This packet registers only the entries whose FDE and function are both registered rebuilds, so every
entry depends on rebuilt content only.

## Result

| | Entries | Windows | Bytes |
|---|---:|---:|---:|
| `.eh_frame_hdr` table, registered | 102,639 | 26,587 | 821,112 |

Table: 135,313 entries (1,082,516 B section with header). This shard covers 75.85% of the section. Left out from
the input rows: none.

Catalogue after `make catalogue` on `1e3168e9743`: non-`.text` raw-equal 14,611,944 → 15,433,056 of 22,176,096 B
(65.89% → 69.59%); whole-ELF raw-equal 82.39% → 83.16%. [summary.json](summary.json) has the counts per owner.

## Method

The table uses encoding `0x3b` (datarel sdata4, relative to the section start H). Every entry is
`(initial_location − H, fde_address − H)`. [register.py](register.py) takes each `.eh_frame` row of the two input
`records.tsv` files. It keeps the row only if:

1. the whole FDE lies inside a registered node115 `.eh_frame` data window whose source bytes equal the node;
2. the FDE length field in those source bytes matches the row size, and its CIE pointer is nonzero (it is an FDE);
3. `initial_location` decoded from the window's source bytes (`pc_begin`, pcrel sdata4 at FDE+8) is the start of a
   registered `.text` window;
4. the computed 8 bytes equal the node's bytes in the table slot whose `fde_address` names this FDE.

The node is read only to compare and to find the slot. The slot's position, its rank in the table sorted by
address, is placement taken from the node, as for other placed windows. The computed entries are written to
[hdr.bin](hdr.bin), one line each in [entries.tsv](entries.tsv) (slot, function, FDE, FDE size, input packet).
Adjacent slots with one owner form one window. Entries overlapping a data window of another shard are left out
(none did).

## Controls

`register.py --self-test` (also run by `tests/test_elf_layout_data_w2_eh_frame_hdr.py`) rejects each of these:
- a flipped `pc_begin` byte in the rebuilt FDE, both with and without the window raw-equal filter;
- an unregistered FDE window;
- an FDE placed 4 bytes later;
- an FDE one byte longer;
- a missing `.text` window;
- an entry placed in the next slot.

The uncorrupted control is accepted.
`register.py --check` verifies every committed entry against the node again. It fails if an FDE window or `.text`
window is gone, or if the shard, entries or pins differ.
Two consecutive import runs gave identical shard, `hdr.bin`, `entries.tsv` and summary hashes
([offline.log](offline.log)).

## Reproduce

```sh
p=research/work-items/RE-002-i11364-elf-layout-data-w2-eh-frame-hdr
python3 $p/register.py            # import: hdr.bin, entries.tsv, summary.json, shard, pins
python3 $p/register.py --check
python3 $p/register.py --self-test
python3 -m unittest tests.test_elf_layout_data_w2_eh_frame_hdr -v
python3 tools/byte_window_overlaps.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

No compiler is needed. The FDEs were rebuilt by the input packets (rustc 1.95.0, Linux x86-64).

## Next

The 32,674 remaining entries follow automatically when their FDEs are registered: re-run the import after each
RE-002 batch. The 12-byte header needs the full FDE count and section geometry. Register it once the layout
writer owns `.eh_frame_hdr` placement.

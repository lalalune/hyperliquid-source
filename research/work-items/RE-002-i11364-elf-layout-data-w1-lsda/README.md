# RE-002 #11364 elf-layout-data w1: `.gcc_except_table` windows from rebuilt exception tables

- Component ID: per window, the owner of the function's current `.text` window (mostly `foundation` dependencies)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation. Each registered table is the compiled table of a rebuilt function whose `.text`
  window is registered with the node FDE's extent, and it equals the node's bytes at the address the node FDE names.
- Scope included: the exception tables that
  [RE-002-node115-unwind-data-windows](../RE-002-node115-unwind-data-windows/README.md) (33,712 tables at `098b1f304d`) and
  [RE-011-i3922-evm-rpc-unwind-data-windows](../RE-011-i3922-evm-rpc-unwind-data-windows/README.md) (137 tables)
  extracted from the rebuilt objects and checked, but left unregistered (their README, "Next", item 1).
- Scope included since 2026-12-25: the zero bytes after a Rust table. rustc fills the section of a table up to a multiple of
  four bytes ([RE-002-i11364-section-link](../RE-002-i11364-section-link/README.md), rule 1), so they are compiler output.
- Scope excluded: the zero bytes between C++ tables (the linker's alignment), tables of functions that were not extracted yet,
  `.eh_frame_hdr`, and any whole-section or whole-ELF claim.

## Result

| | Tables | Windows | Bytes | Filled type-entry bytes | Compiled bytes |
|---|---:|---:|---:|---:|---:|
| `.gcc_except_table`, registered | 33,849 | 12,873 | 1,473,041 | 8 | 1,473,033 |

Left out: none of the 33,849 input tables. Section size: 2,900,276 B; this shard covers 50.8% of it.
Of the bytes, 62,322 are zero bytes after a table. Before they were taken there were 25,389 windows with 1,410,719 bytes; tables that
now meet without a gap share a window.

At import (before the zero bytes): catalogue after `make catalogue` on `a1778555f6`: non-`.text` raw-equal positions 14,600,172 of 22,176,096 B (65.84%);
this shard adds 1,410,719 B (6.36 points). [summary.json](summary.json) has the counts per owner.

## Method

[register.py](register.py) reads each table row of the two input `records.tsv` files and its bytes from the input
`lsda.bin`. A row is kept only if:

1. the function's registered `.text` window still has the node FDE's extent;
2. the row's address is the LSDA address of the node FDE of that function;
3. resetting every type entry to its compiled value and computing it again as D − P (D: the recorded DW.ref slot,
   P: the entry's place in the node) gives the input bytes back;
4. those bytes equal the node's bytes at that address.

The node bytes are compared, never copied. The kept tables are copied as extracted (RE-002 `extract.py`, compiled
objects; only the 8 type-entry bytes are filled) into this packet's [lsda.bin](lsda.bin), one line each in
[records.tsv](records.tsv) with the packet it came from. The input packets add batches and rewrite their files, so
the windows point at this packet's copy and `--check` verifies it again without them. Tables overlapping a data
window of another shard are left out (none did). Adjacent tables with one owner form one window.

## Controls

`register.py --self-test` (also run by `tests/test_elf_layout_data_w1_lsda.py`) rejects each of:
a flipped byte, a changed zero byte after a table, a type entry bound to another DW.ref slot, a table placed 4 bytes later, a function `.text` window
that is gone, and one that is one byte longer; the uncorrupted control is accepted.
`register.py --check` verifies every committed table against the node again and fails if one no longer
reproduces or if the shard, records or pins differ.
Owners are labels that later packets correct, so the check keeps those of the shard and prints how many tables have
another owner now; `--extend` refreshes them.
Two consecutive runs gave identical shard, summary and index hashes ([offline.log](offline.log)).

## Reproduce

```sh
p=research/work-items/RE-002-i11364-elf-layout-data-w1-lsda
python3 $p/register.py            # import: lsda.bin, records.tsv, summary.json, shard, pins
python3 $p/register.py --extend   # the committed rows again, with the zero bytes after Rust tables
python3 $p/register.py --check
python3 $p/register.py --self-test
python3 -m unittest tests.test_elf_layout_data_w1_lsda -v
python3 tools/byte_window_overlaps.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

No compiler is needed: the compiled tables come from the input packets' extraction (rustc 1.95.0, Linux x86-64).

## Next

The remaining bytes of `.gcc_except_table` belong to functions whose objects were not extracted. RE-002
`extract.py` covered 57 of 502 harnesses; running it for the harnesses whose `.text` windows were matched since then
would give their FDEs and tables together.

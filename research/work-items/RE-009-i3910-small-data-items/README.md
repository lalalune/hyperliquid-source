# RE-009 #3910 · Six short strings and three pointer tables named by storage functions

- Component: `storage`; two of the strings are shared and proposed for `foundation`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0 (59807616e), thin LTO, overflow checks. Nothing that is built is run.
- Claim: six data windows, 52 bytes, equal to #115. The pointers of three tables (488 bytes) are checked and stay
  unregistered. No code window and no gate changes. Nothing outside this folder has been edited.

## Result

| Address | Bytes | Content | Reached from | Compiled reader |
| --- | ---: | --- | --- | --- |
| 0x4659e5 | 3 | `rmp` | 0x422f320+0xfb | `savep`, `RE-009-node115-checkpoint-savep` |
| 0x602780 | 17 | `evm_archive_block` | 0x2a191e0+0x63, `&str` 0x6445158 | `async_reader::block`, `RE-009-node115-archive-joins` |
| 0x7cb39e | 6 | format template `{:#x}` | 0x38dcca0+0xd6 | journal frame, `RE-009-i3910-journal-frames` |
| 0x7d2284 | 20 | `cp_checkpoint_height` | 0x44681e0+0x560, `&str` 0x648b880 | `RE-009-node115-restore-mode-dispatch` |
| 0x7d333f | 3 | `Rpc` | 0x44e5d80+0x11, table 0x7d36d0 | `RocksDbShard` `Debug` |
| 0x93be3a | 3 | `Rpc` | 0x5aa7780+0x11, table 0x93c678 | `RocksDbShard` `Debug` |

| Table | Bytes | Pointers | Content | Readers |
| --- | ---: | ---: | --- | --- |
| 0x6408c50 | 24 | 3 | `Exchange`, `Rpc`, `EvmState` | 0x1696b90 |
| 0x6479df0 | 232 | 29 | `DbKind` prefixes | 0x3d4c7c0, 0x3d4cbe0, 0x3d4d000 |
| 0x64b1038 | 232 | 29 | `DbKind` prefixes | 0x57c58d0, 0x57c5cf0, 0x57c6110 |

## Observations

- Each compiled reader equals its #115 function outside its relocation fields. The compiled field and the #115 field
  then name one object each, and pointers (`.rela.dyn` addends) or table offsets lead on. Every object on the way is
  compared over its complete compiled extent. [records.json](records.json) keeps the path.
- The length that the #115 reader uses is checked too: `mov $0x3,%ecx` at 0x422f41f for `rmp`, the second word of the two
  `&str`, and the length tables 0x7d36b8 and 0x93c660 for `Rpc`. The template at 0x7cb39e has no stored length; it ends in
  its zero byte.
- 0x4659e5 is registered with two bytes as the command `rm`. That is wrong. `savep` compares a file extension with the
  three-byte `rmp`. The earlier probe accepted `rm` because it looked for those bytes anywhere in its own `.rodata`.
- `DbKind::prefix_bytes` inlined into the router becomes a compiler-made table of 29 absolute pointers (one
  `switch.table` in `.data.rel.ro`), so the router program does emit the real table. All 29 pointees are equal, for both
  copies. The same holds for the three names in `checkpoint_complete_marker`.
- [readers.log](readers.log): 34 code fields hold the distance to 0x4659e5, 17 of them in `foundation` and one in
  `storage`. 18 hold that to 0x7cb39e, 16 in `foundation`/`vendored-crates` and two in 0x38dcca0. No code field and no
  pointer leads to the two `Rpc`. 0x602780 and 0x7d2284 have one pointer each and no code field.
- Two further hits of that scan are not readers: 0x6186748 (table 0x6408c50) and 0x2c18d25 (0x64b1038) lie inside other
  instructions.

## The lost window at 0x7cb39e

Two commits each removed one of two equal windows, and each relied on the other:

| Commit | Time (UTC) | Removed | Because it was also in |
| --- | --- | --- | --- |
| `13bdb25f89` | 2026-12-25 02:28:14 | `elf-data-core-dec24-w1-section-7cb39e` | `agy-storage-data-wave4.json` |
| `6267007f1f` | 2026-12-25 02:34:58 | `node115-agy-storage-data-w4-7cb39e` | `elf-data-core-dec24-w1.json` |

Neither contains the other. In the parent of each commit both windows were present. `77128665c4` (02:42:26) is the first
merge that contains both, and there the window is gone.

## Tables of pointers only

`compare_data` in `tools/byte_progress.py` refuses a window in which every byte is an `R_X86_64_RELATIVE` slot ("No
comparable non-relocation data bytes"). This is deliberate: `tests/test_node115_data_windows.py` pins the refusal, and
`RE-002-node115-sysroot-data-sections` and `RE-009-i3910-storage-routing-data` leave such objects unregistered. The file
holds only zeros there, so any table of the same size would be equal. A window with a named `R_X86_64_64` symbol is
exempt.

**Proposal: a documented exception, no change to the tool.** Text for the storage identity claim:

> Three storage-owned `.data.rel.ro` tables have no data window because they hold only zero-filled `R_X86_64_RELATIVE`
> slots: 0x6408c50 (24 B), 0x6479df0 (232 B) and 0x64b1038 (232 B), 488 B and 61 slots. For each slot,
> `RE-009-i3910-small-data-items/verify.py` checks the `.rela.dyn` entry and that its addend holds the bytes that the
> compiled table of the same reader names. They count as checked references, not as compared bytes.

The alternative is a narrow rule, not implemented or tested here: accept such a window only when its entry says
`"pointer_table": true`, every slot row carries the size and digest of its pointee, and `[addend, addend + size)` lies in
one registered, relocation-qualified data window that has non-relocation bytes itself. It would have to add zero to every
byte total, and the pinned test would need a case for a table without that evidence. It affects every module, for 488
bytes here, so the exception is the smaller step.

The addends themselves are bytes of `.rela.dyn`. None of the 61 entries (1,464 B) is in a data window. The `RE-002`
`rela-dyn` packets register such entries when they are predicted without reading them. That is a separate task.

## Inferences

- Owner of `rmp`: `foundation`, because half of its readers are there and the literal belongs to a generic file helper.
- Owner of 0x7cb39e: `foundation` with tag `vendored-crates`, as in the window that was lost.
- `Rpc` belongs to storage because only the two tables were found to lead to it.

## Unknown

- The scan does not follow relative tables other than the two named here, so another reader of `Rpc` is not excluded.
- One reader of 0x4659e5 is in no registered code window.
- Compiled and #115 objects agree in content. This says nothing about the order in which the linker placed them.

## Proposed changes

1. [wave4-correction.patch](wave4-correction.patch) corrects `RE-009-node115-agy-storage-data-wave4` and its test: `rmp`
   with three bytes, and both shared strings left to this packet. Afterwards run that packet's `verify.py --write`, which
   regenerates its records and shard (31 windows, 630 B), and refresh its manifest.
2. [entries.json](entries.json) is the shard for the six windows, `research/data-windows/storage-small-data-items.json`.
   It must land together with step 1; otherwise it overlaps the two-byte window at 0x4659e5.

## Harnesses

[harness](harness) has manifests only; the sources stay in the packets named above. Every dependency comes from this
repository and the lock files name no registry. `shard-router` uses the vendored chrono 0.4.38 and parking_lot 0.12.3 in
place of 0.4.45 and 0.12.5; its four functions still equal the six routers. The journal frame uses the dependency
manifest of `RE-009-node115-storage-4of4-dec24-unwind-wave2`. The lock files of
`RE-009-node115-storage-4of4-dec24-data-wave2` no longer resolve with `--locked`, because `node115-db` now depends on
shlex, so its manifests were copied and locked again.

## Reproduce

    p=research/work-items/RE-009-i3910-small-data-items
    python3 -B $p/verify.py --self-test                     # seconds, no compiler
    python3 -B $p/verify.py --rebuild work/small --self-test   # 6 harnesses twice, about five minutes, under 400 MB
    python3 -B $p/readers.py
    (cd $p && sha256sum -c MANIFEST.sha256)

[offline.log](offline.log) is the output of `verify.py --write DIR --self-test`, which rebuilds in the same way and writes
the records first.

## Registration

Five of the six strings are registered in `research/data-windows/storage-small-data-items.json`. The template at
0x7cb39e is left out because RE-009 storage data wave 3 (c6c723674b) had already registered the same six bytes again;
`entries.json` keeps this packet's own check of it. The three pointer tables stay unregistered, as explained above.

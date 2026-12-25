# RE-002 #11364 elf-layout-data w14: FDEs rebuilt from the machine code of registered `.text` windows

- Component ID: per FDE, the owner of the function's registered `.text` window ([summary.json](summary.json))
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation. Part of #11364. No gate is requested. The node is parsed as data and never run.
- Scope included: `.eh_frame` FDEs and their `.eh_frame_hdr` search-table entries for functions whose `.text`
  window is registered and whose FDE no other shard registered at the base commit.
- Scope excluded: the 4-byte LSDA pointer of each LSDA FDE (left open), FDEs of unregistered functions,
  `.gcc_except_table`, CIEs, and any whole-section or whole-ELF claim.

## Result

| Shard | Records | Windows | Bytes |
|---|---:|---:|---:|
| `research/data-windows/elf-layout-data-w14-eh-frame.json` | 3,805 FDEs (2,547 with LSDA) | 5,714 | 288,788 |
| `research/data-windows/elf-layout-data-w14-eh-frame-hdr.json` | 3,803 entries | 3,181 | 30,424 |
| **Total** | | | **319,212** |

At base `831afa7b31`, 4,438 registered functions had no registered FDE. 3,805 FDEs were rebuilt equal to the node (outside the LSDA
pointer). 505 rebuilt FDEs differ from the node and 128 functions are refused by the model, so none of these is
registered (see `stats` in [summary.json](summary.json)). The 2,547 LSDA pointers (10,188 B) are left open. Other shards already
hold 2 of the 3,805 search-table entries, so the hdr shard has 3,803.

## Method

[cfi.py](cfi.py) is an independent model of how LLVM (rustc 1.95.0, x86-64, no frame pointer by default) writes
call-frame information: X86FrameLowering's prologue and epilogue CFI plus the CFIInstrInserter pass. It
decodes the function with capstone, builds basic blocks from direct branches and `.rodata` jump tables, carries
the incoming CFA and saved-register state through the CFG, and emits the CFI at block starts where the state
differs from the block laid out before. Blocks after the prologue that no edge reaches are landing pads. They
run in the full frame, and their presence predicts that the function has an LSDA. The docstring has the full
rule set. The model refuses on anything it does not cover (body stack adjustments, `leave`, other writes of
`rsp`, disagreeing predecessor states).

[register.py](register.py) builds each FDE the way LLVM MC and lld lay it out: length, CIE pointer, `pc_begin`
(pcrel sdata4), `pc_range` = the size of the registered `.text` window, the augmentation data, the program, and
`DW_CFA_nop` padding to a 4-byte boundary. The CIE is the zR CIE, or the zPLR `rust_eh_personality` CIE when
landing pads are predicted. The search-table entry is `(pc − H, fde − H)`.

Inputs read from the node are placement and linked code only. These are: the FDE address from the node's own
`.eh_frame_hdr` entry for the function start (as for every placed window); the code bytes inside the registered
`.text` window and the `.rodata` jump-table entries, as linked (branch targets need the linked displacements).
No `.eh_frame` byte is read before the final comparison. The rebuilt bytes must equal the node: the whole FDE,
or both sides of the LSDA pointer of an LSDA FDE.

## Model accuracy on already registered FDEs

`register.py --validate` runs the same rebuild on every FDE other shards registered from compiled objects. Its
functions have registered `.text` windows of the same size:

| FDEs | Equal | Differ | Refused |
|---|---:|---:|---:|
| no LSDA (81,072) | 75,462 (93.1%) | 2,427 | 3,183 |
| with LSDA (48,642) | 39,389 (81.0%) | 6,478 | 2,775 |

This population includes the GCC-compiled C/C++ code of the node (RocksDB, jemalloc and others: per-push
`DW_CFA_offset`, `remember_state`/`restore_state`). The model does not cover that code. The open FDEs are
almost all rustc code: at the first import (base `4aee54f371`), 6 of the 4,561 open functions started with
`endbr64`. Wrong rebuilds never reach a shard,
because each one must equal the node.

## Verification

```sh
p=research/work-items/RE-002-i11364-elf-layout-data-w14-cfi-synth
python3 -O -B $p/register.py --check       # rebuild all 3,805 committed FDEs again; windows, blobs, pins
python3 -O -B $p/register.py --self-test   # 7 corruption controls rejected, uncorrupted controls accepted
python3 -O -B $p/register.py --validate    # accuracy table above
python3 -m unittest tests.test_elf_layout_data_w14_cfi_synth
```

[offline.log](offline.log): two imports from scratch with the same digests, `--check`, `--self-test`,
`--validate`, `byte_window_overlaps.py` (exit 0) and the unit test.

## Open

- LSDA pointers: the table each pointer names is mostly unregistered. A later wave can take the address from
  LSDA layout order (the next table after the previous registered LSDA FDE's table and fill).
- Model gaps (505 differ, 128 refused): restores in shrink-wrapped epilogues whose return block was
  tail-duplicated, `noreturn` calls followed by a landing pad (the LSDA is then missed), stack probes and
  dynamic stack adjustments.
- The FDE of a function registered later can be rebuilt by running the import again (it skips FDEs that other
  shards hold).

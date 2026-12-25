# RE-002 #11364 elf-layout-data w15: `_Unwind_Resume` LSDA rule, LastInSection padding, LSDA pointers from layout order

- Component ID: per FDE, the owner of the function's registered `.text` window ([summary.json](summary.json))
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation. Part of #11364. No gate is requested. The node is parsed as data and never run.
- Scope included: `.eh_frame` FDEs and `.eh_frame_hdr` entries of registered functions whose FDE no shard held
  at the base commit, and the 4-byte LSDA pointers of LSDA FDEs that
  [w14](../RE-002-i11364-elf-layout-data-w14-cfi-synth/README.md) registered without them.
- Scope excluded: LSDA pointers that registered bytes do not establish, FDEs of unregistered functions,
  `.gcc_except_table`, CIEs, and any whole-section or whole-ELF claim.

## Result

| Shard | Records | Windows | Bytes |
|---|---:|---:|---:|
| `research/data-windows/elf-layout-data-w15-eh-frame.json` | 415 new FDEs (403 with LSDA, 204 of them with the pointer) + 1,238 w14 LSDA pointers | 1,779 | 36,872 |
| `research/data-windows/elf-layout-data-w15-eh-frame-hdr.json` | 415 entries | 348 | 3,320 |
| **Total** | | | **40,192** |

At base `4e81ffb4f8`, 658 registered functions had no registered FDE. With the rules below, 415 of them are rebuilt
equal to the node. 114 still differ and 129 are refused (`stats` in [summary.json](summary.json)). Of the
1,514 LSDA-pointer predictions (w14's 2,547 open pointers plus the 403 new LSDA FDEs, where the chain allows one), 1,442 equal the node.
72 are wrong and are dropped (folded functions, see below). 1,508 pointers (6,032 B) stay open.

## Method

This wave reuses w14's model ([cfi.py](../RE-002-i11364-elf-layout-data-w14-cfi-synth/cfi.py)) and FDE layout
unchanged, loaded from the w14 packet, and adds three rules. w14's committed shards are not rewritten.

1. **LSDA from `_Unwind_Resume`** ([cfi.py](cfi.py)). A direct call or jump to the `_Unwind_Resume` PLT stub
   also predicts an LSDA, because only a cleanup landing pad resumes unwinding. Such a pad often follows a call
   that never returns. The fall-through edge then reaches it, and w14's rule (an unreachable block is a pad) misses it.
   This explained 380 of the 505 rebuilds that differed in w14. The stub address comes from the node's `.rela.plt`:
   the JUMP_SLOT whose `.dynsym`/`.dynstr` name is `_Unwind_Resume`, and the `.plt` stub whose `jmp [rip+X]`
   reads that slot (`0x63f0a50`).
2. **LastInSection padding** (`assemble`). MC pads an FDE to 4 bytes, but pads the last FDE of an object's
   `.eh_frame` to 8 from the section start. lld keeps the input size. The record extent is read from the node
   (placement). The rebuild gets 4 more `DW_CFA_nop` when that extent is exactly 4 bytes longer than the
   4-aligned rebuild. These two sizes are the only ones accepted. This explained 56 of the 505. Across the whole
   node, only 428 Rust/C FDEs have 4 to 7 trailing nops.
3. **LSDA pointer from layout order** (`lsda_tables`). rustc gives every function's table its own
   `.gcc_except_table.<fn>` section, in .text order, and lld keeps input order for both. So the table of LSDA
   function F starts at the next 4-byte boundary after the table of the previous LSDA function P (the tables are
   `.p2align 2`). A pointer is predicted only when registered bytes establish it:
   - every FDE between P and F is registered (a row here, or wholly in another shard) and has no LSDA;
   - P's pointer was kept here, or P's FDE with its pointer is wholly registered elsewhere;
   - a registered `.gcc_except_table` window starts at P's table, and its end gives the address.

   ICF-folded functions keep their unnamed table in that order. So a prediction can be wrong (72 of 1,514). Only a
   pointer whose FDE then equals the node is kept, and only kept pointers serve as P.

Inputs read from the node: placement and linked code (as in w14), the `.rela.plt`/`.dynsym`/`.dynstr`/`.plt`
bytes for the stub address, and `.eh_frame` record extents. In the pointer step, a neighbour's LSDA status and
pointer are read only from wholly registered FDE bytes, and table extents only from registered windows. Every
rebuilt byte must equal the node.

## Model accuracy on already registered FDEs

`register.py --validate` rebuilds every FDE that other shards (not w14/w15) registered from compiled objects
(pointer excluded):

| FDEs | Equal | Differ | Refused |
|---|---:|---:|---:|
| no LSDA (81,072) | 75,612 (93.3%) | 2,277 | 3,183 |
| with LSDA (48,642) | 42,361 (87.1%) | 3,506 | 2,775 |

With w14's rules alone: 75,462 and 39,389 equal (w14 README).

## Verification

```sh
p=research/work-items/RE-002-i11364-elf-layout-data-w15-cfi-lsda
python3 -O -B $p/register.py --check       # rebuild all 1,653 rows and the layout chain again; windows, blobs, pins
python3 -O -B $p/register.py --self-test   # 5 corruption controls rejected, uncorrupted control accepted
python3 -O -B $p/register.py --validate    # accuracy table above
python3 -m unittest tests.test_elf_layout_data_w15_cfi_lsda
```

[offline.log](offline.log) records two imports from scratch with equal digests, `--check`, `--self-test`,
`--validate`, w14's `--check` (still passes), `byte_window_overlaps.py` (exit 0) and the unit tests.

Later waves: FDEs registered after this wave extend the layout chains, so `--check` would find more
predictable pointers than records.tsv holds. Since w20
([RE-002-i11364-elf-layout-data-w20-cfi-catchup](../RE-002-i11364-elf-layout-data-w20-cfi-catchup/README.md)),
`--check` leaves out predictions whose 4-byte pointer a shard other than w14/w15 already holds. w20 registers
8 of them (2 w14 and 6 w15 pointers). The committed rows and windows of this wave did not change.

## Open

- 1,508 LSDA pointers, mostly because the previous LSDA function's table is itself unregistered.
- 114 differing rebuilds: `DW_CFA_GNU_args_size` around calls with stack arguments, tail-duplicated
  shrink-wrapped epilogues, 46 LSDAs whose only pad follows a `noreturn` call and does not resume (terminate or catch
  pads), and 17 predicted LSDAs that the node does not have. Plus 129 refusals (stack adjustments in the body, stack probes).
- Re-run the import after more `.text` windows or `.gcc_except_table` windows land. It skips only its own shards.

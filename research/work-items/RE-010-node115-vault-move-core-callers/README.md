# RE-010 #3925: which #115 bodies call the vault move core `0x44ae810`, and what context do they pass?

- Component ID: `vaults` (issue #3925), shared action-dispatch edge (RE-010).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: analysed on `68617db1fa064ef17d79bd7d3dcffc8573ee6398` (origin/main). No
  reference source exists; `.rs` paths below are panic `Location` strings in the binary.
- Claim status: **observation** for the caller census, call chains, `Location` sequences, stack frames, context
  words and byte witnesses. **Inference**, marked where used: the three transfer bodies are instances of one
  `impl_vault.rs` function; their `base` is the same kind of state object; flag bit 0 selects the deposit path;
  `ctx[2]` is the borrow-lend state. **Unresolved**: the two inner state types, the roots above `0x5501340`,
  `0x5512e10`, `0x55f99b0` and `0x55faa80`, and what `0x51fb310` records for inner body A.
- Scope included: every reference to slot `0x64e7bb0` (relocated to `0x44ae810`) and to `0x44ae810` itself; the
  two chains from `l1/src/action/vault_transfer.rs:27:18` to the move core; the argument and context set-up at
  all four call sites. Excluded: the move core's own semantics (`vaults-move-core-115`), the withdrawal branch,
  share arithmetic (`RE-001-node115-vault-weight-update`, maintainer lane), and the dispatch roots.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-vault-move-core-callers/verify.py
(cd research/work-items/RE-010-node115-vault-move-core-callers && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, standard library plus `tools/x86_115.py` at the base commit (ELF views and its linear decoder
only, no emulation). About 5 s. The script checks the digest. It re-derives every fact below and requires the
result to equal `records.json`. It then applies seven corruption controls to in-memory copies of the image.
`--write` regenerates `records.json`. Readings in the tables are GNU objdump 2.42 `-M intel`; the script compares
bytes, not text. The target is never executed. Static reads only.

## Evidence

Coordinates are ELF virtual addresses. Every listed function has an exact `.eh_frame` FDE (in `records.json`).
The eight bodies that the script decodes (`0x44ae810`, `0x44ae320`, `0x2c3d6a0`, `0x446b3f0`, `0x44a9430` and the
three transfer bodies) decode linearly to their FDE ends. All 126 witnesses sit on decoded instruction boundaries.

### 1. Caller census of the move core

Slot `0x64e7bb0` carries `R_X86_64_RELATIVE` → `0x44ae810` (2,769 bytes). It is the only RELATIVE addend equal to
`0x44ae810`. No rel32 `call`/`jmp` and no `[rip+disp32]` operand in `.text` reaches `0x44ae810` directly. Exactly
four `[rip+disp32]` operands reach the slot, all `ff 15` calls:

| Call | Body (FDE, bytes) | Role |
| --- | --- | --- |
| `0x2c40022` | `0x2c3f5e0` (8,487) | arm 44 vault transfer (`RE-010-node115-vault-dispatch`) |
| `0x44ae5ad` | `0x44ae320` (1,253) | create-vault initial deposit (`RE-001-node115-vault-create-context`) |
| `0x5595a4b` | `0x5594f60` (8,961) | **inner body A**, previously unattributed |
| `0x5599395` | `0x55988f0` (8,985) | **inner body B**, previously unattributed |

### 2. The two inner chains

Exact rel32 caller sets. None of these six functions is address-taken: no `[rip]` operand or RELATIVE addend
names them.

```text
0x5512e10 (2,062 B) @0x5513464 ┐
0x55faa80 (4,297 B) @0x55faef4 ┴> 0x532f980 (184 B, vault_transfer.rs:27:18) @0x532f9cf
   -> 0x558f390 (1,607 B, dex_registry/clearinghouses.rs:11:29) @0x558f4ea,0x558f5bf,0x558f700 -> 0x5594f60 (A)
0x5501340 (2,062 B) @0x5501994 ┐
0x55f99b0 (4,297 B) @0x55f9e24 ┴> 0x532fa40 (184 B, vault_transfer.rs:27:18) @0x532fa8f
   -> 0x55931c0 (1,607 B, dex_registry/clearinghouses.rs:11:29) @0x559331a,0x55933ef,0x5593530 -> 0x55988f0 (B)
```

`0x55f99b0` is the timed inner switch of `RE-010-node115-inner-dispatch`. `vaults-transfer-wrappers-115` rebuilt
`0x532f980` with `0x558f390` as a stub. `RE-014-mid-market-order-builder-115` lists A and B as builder callers.
Both action wrappers load the same `Location` record `0x64a4748`.

### 3. One source function, three instances (inference from observations)

The `Location` records each body loads by rip-relative `lea` are listed in `records.json`. The sequence of
`(file, line, column)` is identical in all three bodies, in this order:

`impl_vault.rs:349:74`, `once.rs:219:20`, `books.rs:19:47`, `qtys/mod.rs:833:1`, `qtys/impl_ntl.rs:70:1`,
`impl_vault.rs:314:67`, `clearinghouse/oracle/oracle.rs:433:18`.

A and B additionally load `qtys/impl_ntl.rs:683:1` three times, between `books.rs` and `qtys/mod.rs`. Each of
the three bodies starts with the same straight-line entry: six pushes, `sub rsp`, `mov rbp,rdx`,
`mov [rsp+d32],rdi`, then a saturating `+1` of `[rcx+0x58]`. That store (`0x2c3f60e`, `0x5594f8e`, `0x559891e`)
is the first non-stack write on every path, before any branch. The move-core calls are also set up the same
way (section 4).

### 4. Arguments and context at each call

`base` is the fourth argument (`rcx`), spilled in the entry block. The context is three contiguous qwords on the
caller's stack. Its address is the move core's first stack argument. The move core (6 pushes, `sub rsp,0xf8`, no
other `rsp` change) reads it at `0x44ae8c0` from `[rsp+0x130]`, i.e. stack argument 0.

| | arm 44 | inner A | inner B | create-vault |
| --- | --- | --- | --- | --- |
| `base` spill | `[rsp+0x18]` | `[rsp+0x20]` | `[rsp+0x18]` | `r15` (`0x2c3db64`) |
| `ctx[0]` | `0x446b3f0(base+0x7c0, 0)` | `0x446b3f0(base+0x1330, 0)` | `0x446b3f0(base+0x7c0, 0)` | `[base+0x7c8]` if `[base+0x7d0] != 0` |
| `ctx[1]` / `ctx[2]` | `base+0x80` / `base+0x670` | same | same | same |
| context address | `[rsp+0x3a0]` | `[rsp+0x60]` | `[rsp+0x1f0]` | `[rsp+0x310]` |
| how it reaches the core | `[rsp]` | `[rsp]` | `[rsp]` | 2nd stack arg of `0x44ae320` (`0x2c3dc3c` push), `[rsp+0x328]`→`r11`→`[rsp]` |
| `r9d` (leader-share gate input) | `0` | `0` | `0` | `1` (`0x44ae5a7`) |
| `rcx` amount | `qword [rdx]` of arg 3, via `[rsp+0x78]` | via `[rsp+0xb0]` | via `[rsp+0x78]` | not traced here |
| flag reaching the call | bit 0 of `[rsp+0x70]` | `[rsp+0x120]` | `[rsp+0xd8]` | — |
| clock read in entry | `base+0x42a0` | `base+0x4e10` | `base+0x42a0` | — |

`0x446b3f0` (113 bytes, slot `0x64e6ad8`) returns `[list+8] + i*0x510` when `i < [list+0x10]`. Otherwise it
takes the `Result::unwrap` failure path. So every `ctx[0]` is element 0 of a 0x510-stride list. The create path
inlines the same read for `i = 0`.

**Inner A's layout differs only past `+0x670`.** Both its list (`+0x1330`) and its clock (`+0x4e10`) sit
`0xb70` above arm 44's. Its `+0x58`, `+0x80` and `+0x670` uses match. A alone also calls `0x51fb310` through
slot `0x64ebc18` (`0x5595fcc`). That callee is the event collector of `RE-010-claim-rewards-path-115`. The call
passes A's `base+0x7c0` (where arm 44 and B keep the list), the context address `[rsp+0x60]`, and `[rsp+0x290]`,
the buffer the move core receives as its result record (`0x5595a20`). The `+0xb70` insertion is an inference
from these two offsets. Path order between the two calls is not established here.

### 5. `ctx[2]` is the borrow-lend state (inference from cross-referenced observations)

`0x44ae810` copies the three context words and calls `0x44a9430` (`0x44ae8c0..0x44ae909`). There, the third word
(`0x44a95bf`) is passed to the user-row lookup `0x369a210` through slot `0x64e6498` (`0x44a95da`). Its `+0x58`
(`0x44a9671`) reaches `0x3694920` (`0x44a9687`). With `ctx[2] = base+0x670` at all four sites, these are
`base+0x6c8` and `base+0x6f8`. `RE-010-node115-borrow-lend-dispatch` binds those two fields to the borrow-lend
reserve records and user rows. So the "factor" store of commit `040456a3b` (`extra-conversion`) is the
borrow-lend reserve. The vault-amount extra term is the vault's token-0 borrow-lend supply, valued at the supply
index (`+0x78`) with flooring by `1e14`. This holds for deposits through all four callers.

## Implementation and comparison

Not yet implemented in Rust. This packet adds no code. It establishes that the existing reconstructions of the
arm 44 body and of `0x44ae810`/`0x44a9430` apply unchanged to the two inner instances. The exceptions are the
offset shift and the extra `0x51fb310` call in A. Controls, each required to be caught by its own check family:
an extra slot call in padding `0x532fa38` (census); `ctx[2]` `0x670→0x678` at `0x55992f5` (contexts); a list
call redirected to slot `0x64e7bb8` (contexts); `Location` line `314→315` (locations); move-core frame
`0xf8→0x100` (frames); `r9d` zeroing replaced by `mov r9b,1` (witnesses); and a RELATIVE addend set to
`0x55988f0` (chains). Result: 7/7 detected.

## Results and limitations

- Move-core call sites attributed: 4/4. Chain targets with exact caller sets: 6/6, none address-taken.
  `Location` sequences: three bodies equal modulo three `impl_ntl.rs:683:1` loads. Witnesses: 126/126 on decoded
  boundaries. Controls: 7/7.
- The censuses are byte scans. A `[rip+disp32]` form followed by an immediate would be mis-targeted. A
  pointer to `0x44ae810` copied out of the slot into other data would not be seen. RELATIVE addends cover static
  data only.
- Not path-sensitive. The amount and context stack slots are not proven unmodified between their store and the
  call. The reload of `r12` from the `base` spill is taken from `RE-010-node115-vault-dispatch` for arm 44. For
  A and B it is inferred from the shared structure.
- No progress gate is requested. This maps callers; it does not close any vault body.

Next question: what are inner state types A and B? Trace `0x5501340`/`0x5512e10` and `0x55f99b0`/`0x55faa80` to
their dispatch roots and name the object at A's `base+0x7c0`. Then decode what `0x51fb310` records from the
move result in A (event layout and discard rule).

# RE-007 #3920: Do the dex-registry windows registered since 2026-12-18 hold up when re-derived from the #115 bytes?

- Component ID: `dex-registry` (issue #3920, task RE-007), identity gate.
  The issue closes the gate only after an independent review with
  reproducible commands. This packet re-derives the comparison of the 72
  `dex-registry` windows (70,508 B, 31 packets) that were missing from the
  registry at `62701879d0` (main on 2026-12-18 01:30 UTC) and present at
  `16a103c42a` (main on 2026-12-19 05:08 UTC). The selection is the same
  at `75d4d64948`, where `records.json` was last re-derived.
- Target release and full SHA-256: Linux x86-64 node #115,
  `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: review base
  `75d4d64948` (records), `16a103c42a17a63135d410c59c1542822e8992d4`
  (selection end), selection base
  `62701879d07a6c743cd0538ec0da4eb49dbec58e` (the same selection base as
  the action-dispatch packet `RE-010-i3924-dispatch-window-revalidation`).
  The probe bytes are the committed excerpts that the registry names.
  Nothing was rebuilt.
- Claim status: observation. `verify.py` reads the ELF and, for each
  window, the registry entry (extent, digests, excerpt, relocation list) and
  the per-field records it points to. It does not read the registry's
  comparison results or the packets' difference offsets and verdicts. It uses
  `tools/x86_115.py` to load the image and read FDE extents and `.rela.dyn`,
  parses `.rela.plt`, `.dynsym`, `.dynstr` and the program headers itself,
  and decodes with capstone 5.0.7.
- Method: the checks and most of the code are those of
  `RE-010-i3924-dispatch-window-revalidation/verify.py` (94c21dc5ae), with
  `COMPONENT = 'dex-registry'`. The additions are listed under Evidence.
- Scope included: the 72 windows listed in [records.json](records.json).
- Scope excluded: windows registered before `62701879d0`, and windows
  whose entry changed after it but whose id existed then; whether each
  probe callee is the same function as the target callee (no probe ELF is
  committed; only symbol consistency inside a window, import names and the
  recorded callee sizes are checked); the data behind PC32 fields that
  record no bytes; CIE and CFA; whether the committed source still builds
  the probe bytes.

## Reproduce

From the repository root, with Python 3 and capstone. The node binary is read
as bytes and never executed. About 5 s.

```sh
p=research/work-items/RE-007-i3920-dex-registry-window-revalidation
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff "$p/verify.log" -
```

The default mode re-derives every record from the current registry and
requires equality with `records.json`. Callee registration is excluded from
that equality: the `callees registered` line of the log grows as other work
registers the callees listed below. `--write` selects the windows again from
git history and rewrites `records.json`.

## Evidence

For each window, `verify.py` runs checks 1 to 9 of the action-dispatch
packet:

1. `[start, end)` is an exact `.eh_frame` FDE.
2. The target bytes and the probe excerpt hash to `target_body_sha256` and
   `source.body_sha256`.
3. Every byte that differs lies inside a declared four-byte field (or, for a
   relaxed TLS field, in the rest of its instruction; see below).
4. Capstone decodes the target and the probe linearly to the window end, with
   the same instruction boundaries.
5. Every field is the rel32 of a direct branch or the disp32 of a memory
   operand of its instruction, and its target bytes equal that displacement.
6. The kind fits the instruction and the destination (PLT32: a direct branch
   to an FDE start or a PLT entry; GOTPCREL: a RIP-relative operand on a
   `.got` slot that `.rela.dyn` fills, whose RELATIVE value in `.text` is an
   FDE start; PC32: a RIP-relative operand on an FDE start or a data section).
7. Every recorded destination, filled qword, callee and data constant equals
   the decoded value.
8. Fields that name the same probe symbol decode to one symbol address.
9. A field on an import names the dynamic symbol that its slot binds.

The dex-registry packets record more than the action-dispatch ones. The
unchanged script flagged 38 of the 72 windows: 35 for claim keys it does not
read (its policy: an unread claim fails the window) and 3 for kind 22 fields,
which left 25 differing bytes outside its masks. Neither is a divergence.
Each key is now checked as its producer writes it:

| Key | Producer | Check against #115 |
|---|---|---|
| `relaxation` = `gottpoff-ie-le`, kind 22 | `RE-010-dex-hip3-*` `census.py` (`488b1d` -> `48c7c3`) | probe `mov r64, qword ptr [rip + disp32]` and target `mov r64, imm32` at the same address and length, same register, field = disp32 = imm32; TP offset inside PT_TLS (`MemSiz 0x1180`, align 0x10); only that instruction's bytes before the field may differ; one TP offset per TLS symbol across all windows |
| `base` | `RE-010-dex-*` `census.py` (S of S + A - P) | equals destination - addend - 4 - bytes after the field |
| `literal` | hex with `symbol_offset` (`census.py`), text with `section` (`check.py`, `replay.py`) | target bytes at S equal it, in a data section |
| `section` | probe input section (`check.py`, `replay.py`) | its output section (`.rodata`, `.data.rel.ro`, ...) holds S |
| `line`, `column`, `source` | `RE-001-node115-hip3-deposit-pretty` | the 24-byte Location at S has that line and column; its RELATIVE-filled file pointer and length give a name ending in `source` |
| `resolved` | same | an integer is the slot's RELATIVE value; a name is the import the slot binds |
| `pointee` | `RE-001-node115-outcome-subdeployer-writers` | the slot's RELATIVE value |
| `callee_bytes`, `linked_size`, `helper_size` | `RE-010-dex-cap-apply`, `RE-001-node115-hip3-backstop-writers`, outcome-subdeployer | exact FDE size of the callee the field reaches |
| `helper_offsets` | outcome-subdeployer | each is the rel32 or disp32 of an instruction of the target callee |
| `symbol_offset`, `local_size` | probe facts | counted, not checked (no probe ELF) |
| `filled_in_source` | `RE-001-node115-exact-copy-registration` | provenance flag (rows decoded from the source window); counted, the field itself gets checks 3 to 9 |

The relaxed TLS fields are in `0x1865570` (+864), `0x3fac2d0` (two) and
`0x48398b0` (+806). All four decode to TP offset -1104 (-0x450) for
`std::hash::random::RandomState::new::KEYS`. The target code uses it as
`mov rbx, -0x450` then `cmp byte ptr fs:[rbx + 0x10], 0` (`0x18658cd`,
`0x4839bd3` with r13). A byte scan of the file finds the encoding of
`mov r64, -0x450` (`48`/`49 c7 c0+r b0 fb ff ff`) 405 times. 9 bytes of
the four instructions differ outside the fields (opcode 8b -> c7, ModRM,
and in `0x48398b0` REX.R -> REX.B).

Code destinations, direct or through a RELATIVE slot, are then looked up
among the registered windows of every component.

| Packet | Windows | Starts | Bytes | Fields | Differing | Claims | Imports |
|---|---:|---|---:|---:|---:|---:|---:|
| RE-001-i3920-dexreg-asset-settings | 2 | 0x448c930 0x448d090 | 755 | 15 | 56 | 0 | 0 |
| RE-001-i3920-dexreg-user-flags | 2 | 0x448d1f0 0x448d3b0 | 888 | 6 | 20 | 0 | 2 |
| RE-001-node115-deployer-pair | 2 | 0x17bf880 0x2bc3310 | 1,025 | 8 | 30 | 0 | 0 |
| RE-001-node115-exact-copy-registration | 17 | 0x14bcbe0 0x224b130 0x2257290 0x225d4d0 0x23cd2b0 0x2750eb0 0x2751010 0x2751270 0x2d2ec90 0x4207750 0x433d0c0 0x433d220 0x4526210 0x4527360 0x4d72a90 0x52c0d40 0x58df340 | 8,405 | 169 | 388 | 0 | 9 |
| RE-001-node115-hip3-backstop-writers | 2 | 0x5360a20 0x5360d60 | 572 | 9 | 30 | 13 | 0 |
| RE-001-node115-hip3-deposit-pretty | 1 | 0x5360b00 | 607 | 16 | 59 | 30 | 1 |
| RE-001-node115-outcome-subdeployer-writers | 2 | 0x53629d0 0x5363610 | 1,365 | 26 | 85 | 38 | 0 |
| RE-001-node115-seven-cleanup | 1 | 0x5b0f1b0 | 417 | 10 | 34 | 0 | 1 |
| RE-004-i3920-schema-box | 1 | 0x44e2e80 | 65 | 4 | 16 | 0 | 1 |
| RE-007-i3920-dex-info-record-builders | 2 | 0x2f17210 0x2f173b0 | 958 | 25 | 100 | 0 | 7 |
| RE-007-i3920-dex-registry-upper-name-scan | 1 | 0x3d2a6b0 | 122 | 1 | 4 | 1 | 1 |
| RE-007-i3920-tracker-bool-field | 1 | 0x4309810 | 267 | 4 | 13 | 0 | 0 |
| RE-007-node115-dex-registry-codec-167 | 3 | 0x21f5d30 0x41277b0 0x526e940 | 501 | 9 | 27 | 0 | 0 |
| RE-010-dex-approval-guard | 1 | 0x4527670 | 433 | 10 | 39 | 10 | 1 |
| RE-010-dex-cap-apply | 2 | 0x2c44900 0x55a6f90 | 1,668 | 30 | 109 | 44 | 2 |
| RE-010-dex-deployer-edges | 4 | 0x2f59670 0x449fd20 0x47b46f0 0x549e040 | 2,050 | 0 | 0 | 0 | 0 |
| RE-010-dex-disabled | 1 | 0x2bc44a0 | 710 | 19 | 75 | 0 | 1 |
| RE-010-dex-hip3-dispatch | 1 | 0x2bc2ec0 | 822 | 28 | 108 | 0 | 3 |
| RE-010-dex-hip3-json | 2 | 0x3fac2d0 0x449f8d0 | 9,794 | 206 | 786 | 2 | 15 |
| RE-010-dex-hip3-low | 2 | 0x1865570 0x2b86f90 | 2,372 | 51 | 197 | 1 | 2 |
| RE-010-dex-hip3-schema | 1 | 0x3ffbbf0 | 8,676 | 156 | 589 | 0 | 7 |
| RE-010-dex-hip3-visitor | 1 | 0x48398b0 | 2,202 | 46 | 175 | 1 | 2 |
| RE-010-dex-json-moh | 1 | 0x449f3b0 | 1,031 | 35 | 127 | 44 | 0 |
| RE-010-dex-key-decay | 1 | 0x2751a50 | 501 | 20 | 79 | 25 | 0 |
| RE-010-dex-moh | 2 | 0x44f6f40 0x44fc220 | 2,984 | 75 | 300 | 96 | 0 |
| RE-010-dex-moh-fields | 7 | 0x21f6c40 0x2cec9a0 0x4127370 0x4170660 0x417f870 0x5270160 0x567af50 | 3,293 | 64 | 229 | 68 | 3 |
| RE-010-dex-named-outcomes | 2 | 0x2272770 0x22755b0 | 2,332 | 44 | 146 | 0 | 2 |
| RE-010-dex-perpdex-json | 2 | 0x3fc7310 0x4042ae0 | 9,405 | 161 | 618 | 0 | 12 |
| RE-010-dex-role | 2 | 0x44be0a0 0x466da10 | 1,702 | 42 | 158 | 0 | 3 |
| RE-010-dex-sub-deployer-loop | 1 | 0x2255a40 | 1,284 | 19 | 67 | 0 | 2 |
| RE-010-dex-upper-associations | 2 | 0x5274280 0x52df900 | 3,302 | 42 | 149 | 0 | 4 |
| total | 72 | | 70,508 | 1,350 | 4,813 | 373 | 81 |

Claims are the recorded per-field values of check 7 and of the table above.
Imports are the fields check 9 names against a dynamic symbol.

`84bae5372e` (RE-001 #11355, 2026-12-19 05:19 UTC) refilled the operand
fields of 9 exact-copy excerpts (`0x14bcbe0`, `0x224b130`, `0x2257290`,
`0x225d4d0`, `0x2751010`, `0x2d2ec90`, `0x4207750`, `0x4d72a90`,
`0x52c0d40`) with their #115 destinations after the first records were
written. Their differing bytes fell from 516 to 295; all 9 still confirm,
and `records.json` was re-derived for the same 72 windows at `75d4d64948`.

## Controls

Each window is derived again with one input corrupted. A corrupted window
must fail. All 459 runs fail.

| Control | Windows | First failing check |
|---|---:|---|
| One probe byte outside every field flipped, digest updated | 72 | 3 |
| First field moved by one byte | 68 | 3 (67), 5 (1, `0x2257290`) |
| First field kind swapped (PLT32 and GOTPCREL exchanged, PC32 to GOTPCREL) | 68 | 6 |
| Extra field over an instruction start | 72 | 5 |
| Window one byte short, digests updated | 72 | 1 |
| First recorded destination plus 0x10 | 9 | 7 |
| First recorded `base` plus 0x10 | 11 | 7 |
| First recorded `literal` character changed | 9 | 7 |
| First recorded callee size plus 1 | 6 | 7 |
| Recorded Location line plus 1 | 1 | 7 |
| First recorded `pointee` plus 0x10 | 2 | 7 |
| Probe opcode of the first relaxed TLS field changed (8b -> 8a), digest updated | 3 | relaxation |
| `relaxation` removed from the first kind 22 field | 3 | field parse |
| Probe symbol of a field with another destination copied to a later field | 40 | 8 (39), 9 (1) |
| Probe symbol of an import renamed | 23 | 9 |

The 4 windows of `RE-010-dex-deployer-edges` have no field, so the two
first-field controls do not apply to them.

## Results and limitations

- 72 of 72 windows confirmed, 70,508 B. 1,350 fields: PLT32 708, PC32 338,
  GOTPCREL 300, relaxed GOTTPOFF 4. 4,813 bytes differ: 4,804 inside fields
  and 9 in the four relaxed TLS instructions. 65,099 of the 65,108 bytes
  outside fields are equal.
- Every field is the rel32 or disp32 of its instruction, and every kind fits.
  PLT32 reaches 667 FDE starts and 41 PLT entries. GOTPCREL reads filled
  slots: 260 hold FDE starts and 40 are imports. PC32 reaches FDE starts
  (27), `.data.rel.ro` (161) and `.rodata` (150).
- All 373 recorded per-field claims equal the decoded values: base 194,
  destination 92, literal 45, callee sizes 18 (`callee_bytes` 14,
  `linked_size` 2, `helper_size` 2), section 9, resolved 4, relaxation 4,
  Location 3, pointee 2, helper offsets 2.
- 588 named probe symbols decode to one address each within their windows.
  62 import fields name the symbol their slot binds; 19 carry no symbol.
- Disclosed, not checked: 8 fields of 4 exact-copy windows carry
  `filled_in_source`. In `0x5360a20` and `0x5360d60` the probe's
  `collect_seq` is 1,100 B and the target callee 1,165 B (`local_size`,
  `linked_size`): the windows match, their callee is another build.
- 509 of 520 code destinations are registered windows. These 11 distinct
  callees are not registered at `16a103c42a`: 0x1e14ba0 (from 0x2bc2ec0),
  0x2248140 (0x2751270), 0x2346690 and 0x2d32de0 (0x2d2ec90), 0x3d517e0
  (0x417f870), 0x3f81d30 and 0x40d5a00 (0x4042ae0), 0x4138360 (0x433d220),
  0x469b1d0 (0x2f173b0), 0x4e17580 (0x48398b0), 0x5297a60 (0x5360a20).
- No divergence was found, so no window or registry entry changes. This
  confirms the target side of every field. It does not show that a probe
  callee is the target callee beyond import names and recorded sizes. No
  progress gate is requested.
- Next question: apply the same checks to the dex-registry windows
  registered before `62701879d0`, and take the 11 unregistered callees to
  their owners (`0x1e14ba0` is an open `MainOrHip3` registry row).

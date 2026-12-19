# RE-010 #3919: the 844 exchange windows' masks sit on relocatable operands in #115, and every bound destination equals the decode

- Component ID: `exchange` (all registry windows with `component` = `exchange`, target `node115` and a relocation
  list: 844 windows, 1,310,175 B, at the source commit)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `5de5e7f0fb87997527d9ca323a424906221854f0` (main when `census.tsv` and `queue.tsv` were derived;
  the first census, 711 windows, was derived at `ae724c1d8c`)
- Claim status: observation. The target bytes are decoded with capstone and nothing is executed. The census checks
  what the relocation masks cover and that every destination the evidence binds to a field is the one the #115 bytes
  reach. It does not identify the destinations of the fields no evidence binds.
- Scope included: each window's relocation rows (offset, width, kind, relaxation and any recorded destination) and
  the destinations bound in the record that holds the relocation list, against the decode of `[start, end)`.
  Excluded: symbol names that carry no address, addresses in the rebuilt objects, raw-equal windows without
  relocations, the nested copy check of the dcopy windows (`differing.json` records it), and other components.

The identity gate counts a window when the rebuilt code equals #115 outside its relocation fields, with each
relocation destination checked. `tools/byte_progress.compare` accepts any recorded four-byte field of an allowed kind
(PC32, PLT32, GOTPCREL(X), TPOFF32, named TLS relaxations) as a mask. It never decodes the target, so a field on an
immediate, a stack or struct offset, or an in-function branch would hide a real difference. It also does not check
where a field leads. This census checks both for exchange and lists the windows whose destinations no evidence binds.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-exchange-mask-operand-census/verify.py
(cd research/work-items/RE-010-node115-exchange-mask-operand-census && sha256sum -c MANIFEST.sha256)
```

Ubuntu 24.04, Python 3.12.3, capstone 5.0.7, `tools/byte_progress.load_registry` and `tools/x86_115.py`; about 12 s.
`--write` regenerates `census.tsv` and `queue.tsv` from the current registry. Without it, the windows the table names
are re-derived and must match. A window that has since left the registry or changed its extent or relocation count
is reported as skipped, and a window whose bindings changed is reported with its new counts, because other lanes
move windows and add evidence. `queue.tsv` must be the projection of `census.tsv`. `offline.log` is the output.

## Evidence

### Masks

Each recorded field must be one of these forms in the linear capstone decode of the window (the decode must reach
the field):

| Form | Fields |
| --- | --- |
| rel32 of a `call`/`jmp`/`jcc` whose destination lies outside the window | 7,949 |
| disp32 of a rip-relative memory operand | 8,877 |
| disp32 of an `%fs` operand with kind 23 (TPOFF32) | 0 |
| kind 22 with relaxation `gottpoff-ie-le`, thread-pointer offset -0x450: imm32 of `mov $-0x450, reg` (windows `0x17fbf60`, `0x1d79180`, `0x2f802b0`, `0x47d3140` at +19, `0x182a3c0`, `0x2fb0190`, `0x48038a0` at +306, `0x470ab70` at +34) or disp32 of `lea -0x450(%rdi), %rdi` (`0x470ab70` at +774, instruction `0x470ae73`) | 9 |
| total | 16,835 of 16,835 |

No field is an in-function branch, an immediate, or bytes inside or after an instruction. capstone 5.0.7 gives no
`disp_offset` for some rip-relative SSE forms (`pxor`, `pcmpeqd`, `pcmpeqb`, `ucomisd`, `punpckldq`, `subpd`). Their
disp32 is located as the last four bytes before any immediate and must read back as the decoded displacement.

### Bound destinations

For each field the decode gives a destination D (the call or jump target, or the rip-relative address, which is the
GOT slot for a GOTPCREL field). The census reads every destination the window's evidence binds to a field:

| Source | Format read | Must equal |
| --- | --- | --- |
| relocation row `target`, `destination`, `address`, `expected`, `resolved`, `target_fn`, hex `callee` | address | D, or the RELATIVE addend of the GOT slot D |
| relocation row `slot_value`, `relative_addend`; `slot` `[8, addend, ""]` or `[6, 0, name]` | GOT slot contents | the slot's RELATIVE addend; the .dynsym name or index of its GLOB_DAT import |
| record `bindings` with an `offset` (keys as above, plus `dest`, `node`, `slot`, `slot_value`, `slot_import`, `import`) | address, slot contents or import name | as above |
| record `bindings` `[offset, symbol, address]` or `[offset, address]` | address | as above |
| record `bindings` with an `operand` (no offset) | placed on the field whose bytes equal the operand | as above |
| record `bindings` without offset or operand (an integer, a keyed address, or the window's own `destinations`) | a set | some field must reach each one |
| record `referents` `[offset, c/d, twin, copy]`; `differing_fields` `[offset, twin, copy]` | copy side | D exactly |
| record `placed`, `placements` (`destination_va`), keyed `destinations` | address | as above |

The record is the pointer's parent, or the whole document for a one-key pointer (`["relocations"]`, used by
`node115-i3919-begin-block-map104-247a840`). A `start` or `end` it gives must equal the window's. A claim on an
operand the window does not mask (filled from #115) is checked the same way and counted separately.

Not read, because they bind no field of this window: `bindings` rows whose `destinations` belong to a callee at
another `address` (2 windows), unkeyed `destinations` sets, which name no field and in some packets list a peer
copy's destinations (17 windows),
`swaps` in `RE-009-abci-begin-results` (the wrong callees its controls swap in; reading them as destinations fails
at `0x562f0e0` +67), symbol names (`symbol`, `referent`), and rebuilt-object addresses (`linked`, `base`,
`linked_fn`).

Results at the source commit:

- 4,303 claims on masked fields and 5,727 on unmasked operands equal the decode; none differs.
- 3,527 of the 16,826 rel32/rip fields are bound; 13,299 are not.
- 336 windows (181,332 B) have every rel32/rip field bound, 11 have no rel32/rip field, none is partly bound, and
  497 windows (1,123,929 B) have no bound field. `queue.tsv` lists those 497, largest first: the queue for
  destination checks.
- The largest queue sources (relocation evidence packet): `RE-010-i3919-exchange-reader-links` 68 windows
  330,715 B; `RE-010-i3919-exchange-decoder-links` 31 windows 247,180 B; `RE-002-node115-deps-wave-operations`
  18 windows 83,430 B; `RE-008-alt-pair-contexts` 6 windows 55,959 B; `RE-002-node115-deps-wave-deployments`
  10 windows 47,653 B.
- Independent check: `llvm-objdump` decodes `0x247a8a1` and `0x247a8d9` as `call 0x244ea80`, the address the
  document-level bindings of `0x247a840` give for +98 and +154.

### Corruption controls

Each must fail, and does (`offline.log` names the window and the reported difference):

- masks, on `node115-exchange-multisig-json-27576e0` +87: the field shifted by one byte; moved to the in-function
  rel32 at +24; moved to the plain imm32 at +95; its recorded `target` moved to the window start + 1;
- one bound destination moved by one byte for each source: `bindings` address, slot_value and import name;
  `referents` and `differing_fields` copy side; `placed`; `placements`; the window's own `destinations`; a
  `[offset, symbol, address]` row, also as the document-level record of `0x247a840`; relocation-row `expected`,
  `resolved`, `target_fn`, `slot_value`, `relative_addend`, and the RELATIVE and GLOB_DAT `slot` triples;
- a record whose `start` names another window.

## Implementation and comparison

No Rust or registry change. The census checks the masks and bound destinations independently of each packet's own
comparison.

## Results and limitations

- Metrics: 844/844 windows and 16,835/16,835 fields have an accepted form; 10,030/10,030 bound destinations equal
  the decode; 22/22 controls detected. No gate is requested; `identity` stays false.
- Not covered: the destinations of the 13,299 unbound rel32/rip fields. A field on the right operand can still point
  at the wrong callee or data until something binds it. Symbol-only evidence (relocation `symbol` names) is not an
  address and is not checked here.
- Windows added after the source commit are not in the table. Rerun with `--write` to extend it.
- Next question: bind the destinations of the queue's largest windows, starting with
  `RE-010-i3919-exchange-reader-links` and `RE-010-i3919-exchange-decoder-links`, by resolving each relocation
  `symbol` to the #115 address the field reaches and recording it in the window's record.

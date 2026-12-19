# RE-010 #3919: every masked relocation field of the 711 exchange windows is a relocatable operand in #115

- Component ID: `exchange` (all registry windows with `component` = `exchange`, target `node115` and a relocation
  list: 711 windows, 999,391 B, at the source commit)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `ae724c1d8c8f65878d80a587d0896eb5b4ea5f42` (main when `census.tsv` was derived)
- Claim status: observation. The target bytes are decoded with capstone and nothing is executed. The census checks
  what the relocation masks cover. It does not check where most fields lead.
- Scope included: each window's relocation rows (offset, width, kind, relaxation, and the bound target where a row
  records one) against the decode of `[start, end)`. Excluded: binding each destination to the rebuilt symbol
  (left to the packets that registered the windows), raw-equal windows without relocations, and other components.

The identity gate counts a window when the rebuilt code equals #115 outside its relocation fields.
`tools/byte_progress.compare` accepts any recorded four-byte field of an allowed kind (PC32, PLT32, GOTPCREL(X),
TPOFF32, named TLS relaxations) as a mask. It never decodes the target, so a field on an immediate, a stack or
struct offset, or an in-function branch would hide a real difference. This census rules that out for exchange.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-exchange-mask-operand-census/verify.py
(cd research/work-items/RE-010-node115-exchange-mask-operand-census && sha256sum -c MANIFEST.sha256)
```

Ubuntu 24.04, Python 3.12.3, capstone 5.0.7, `tools/byte_progress.load_registry` and `tools/x86_115.py`; about 7 s.
`--write` regenerates `census.tsv` from the current registry. Without it, the windows the table names are
re-derived and must match. A window that has since left the registry or changed its extent or relocation count is
reported as skipped, not failed, because other lanes move windows between components. `offline.log` is the output.

## Evidence

Each recorded field must be one of these forms in the linear capstone decode of the window (the decode must reach
the field):

| Form | Fields |
| --- | --- |
| rel32 of a `call`/`jmp`/`jcc` whose destination lies outside the window | 5,420 |
| disp32 of a rip-relative memory operand | 5,653 |
| disp32 of an `%fs` operand with kind 23 (TPOFF32) | 0 |
| imm32 of `mov reg, imm32` with kind 22 and relaxation `gottpoff-ie-le` (the relaxed `mov $-0x450, reg` in windows `0x17fbf60`, `0x1d79180`, `0x2f802b0`, `0x47d3140` at +19 and `0x182a3c0`, `0x2fb0190`, `0x48038a0` at +306) | 7 |
| total | 11,080 of 11,080 |

No field is an in-function branch, an immediate, or bytes inside or after an instruction. capstone 5.0.7 gives no
`disp_offset` for some rip-relative SSE forms (`pxor`, `pcmpeqd`, `pcmpeqb`, `ucomisd`, `punpckldq`, `subpd`). Their
disp32 is located as the last four bytes before any immediate and must read back as the decoded displacement. The
26 rows that record a `target` all equal the decoded destination.

Corruption controls (on `abci-p02-json-writer-2bb39d0`, field +116; each must fail): the field shifted by one byte
(no operand at +117); the field moved to the in-function rel32 at +24; the field moved to the plain imm32 at +126; a
recorded target moved to `0x2bb39d1` while the bytes reach `0x60c487`.

## Implementation and comparison

No Rust or registry change. The census checks the masks independently of each packet's own comparison. It does
not check the per-field destinations (symbol to address), except the 26 rows that record a target.

## Results and limitations

- Metrics: 711/711 windows and 11,080/11,080 fields have an accepted form; 26/26 recorded targets equal; 4/4
  controls detected. No gate is requested; `identity` stays false.
- Not covered: destination binding for the other 11,054 fields. A field on the right operand can still point
  at the wrong callee or data. That check belongs to each window's packet (for example
  `RE-010-node115-validator-entry-twin-check` for two copies).
- Windows added after the source commit are not in the table. Rerun with `--write` to extend it.
- Next question: which exchange windows cite relocation records without a bound target, and do their
  destinations match the rebuilt symbols? Start with the largest windows that have no `bindings` list.

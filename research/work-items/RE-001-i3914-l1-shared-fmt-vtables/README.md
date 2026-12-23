# RE-001 #3914: 15 fmt trait-object vtables of Round and Decibps against a rustc probe

- Component: l1-shared. Issue: #3914 (data and layouts).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: 15 `.data.rel.ro` data windows (480 B) registered, all raw-equal, with the method word recorded as a
  `.rela.dyn` RELATIVE field. No code window or gate change.

## Question

A scan of every RELATIVE word in `.data.rel.ro` that points at the start of a registered first-party l1-shared code
window, outside every data window, found 21 single-method vtables `[0, size, align, fmt]`. 15 have a slot formatting
`Round` or `Decibps`, both l1-shared in type-owners.tsv; 6 format `ConsensusTxHash` or `Unverified`, which
type-owners.tsv does not list, so they are left out and listed under `skipped` in [records.json](records.json).

## Result

[fmtvt.py](fmtvt.py) builds [probe.rs](probe.rs) into [probe.o](probe.o) (rustc 1.95.0, `opt-level=3`, one codegen unit,
v0 symbols; the rebuild in [offline.log](offline.log) is byte-identical) and takes the four vtables whose one `R_X86_64_64`
at offset 24 names the Debug fmt of `Round`, `&Round`, `Decibps` and `&Decibps`. Each #115 vtable is paired with
the probe vtable of the Self type its slot label names.

| Self type | Vtables | Slots (registered windows) |
| --- | ---: | --- |
| `&Round` | 8 | `0x2d487c0`, `0x53d4fc0` |
| `Round` | 5 | `0x27876b0`, `0x2e2ff10`, `0x564d0d0`, `0x5966390`, `0x5aa78c0` |
| `&Decibps` | 1 | `0x2c7c7e0` |
| `Decibps` | 1 | `0x2e21fb0` |

All 32 bytes are equal for every one: null drop, size 8, align 8 and a zero method word that carries the only
RELATIVE relocation, at offset 24. Its addend is the start of the registered l1-shared window named in the record.

## Observations, inferences, unknowns

- Observed: the bytes, the relocation layout, the addends and the windows they start.
- Inferred: the Self types, from the slot window labels. The header only shows a type with no drop glue, size 8 and
  align 8, so it does not separate `Round(u64)` from any other such type, nor `Debug` from `Display`: a
  one-method fmt vtable looks the same for both traits. The method bodies are counted under their code windows,
  not here.
- Unknown: the owners of `ConsensusTxHash` and `Unverified`, whose 6 vtables stay open.

## Reproduce

```sh
python3 research/work-items/RE-001-i3914-l1-shared-fmt-vtables/fmtvt.py
python3 tests/test_l1_shared_fmt_vtables_115.py
```

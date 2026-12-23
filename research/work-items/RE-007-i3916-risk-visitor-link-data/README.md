# RE-007 #3916 · Literal sections and a jump table of risk consumers, from frozen visitor-link output

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses, exclusive ends.

[RE-007-alt-serde-visitor-links](../RE-007-alt-serde-visitor-links/README.md) committed the relocation fields of its
compiled consumers in `symbols.json` (written by its `extract.py` from the twelve census harness builds). For a PC32 field
into a relocation-free `.rodata` section it records the section bytes from the referenced offset (`bytes`); for a section
of PC32 cells against the function it records every cell's case offset (`jump`). [frozen.py](frozen.py) reads those
records for the registered, untagged risk windows that have one compiled symbol option, keeps fields with addend -4 (so
the record starts at offset 0 of the section) and literals of at least 8 bytes, and computes the #115 section address from
the #115 displacement. **No compiler runs here**; the evidence is that packet's frozen compiler output.

## Observed ([offline.log](offline.log))

| | Candidates | Equal to #115 | Already covered | Other readers | Registered |
|---|---:|---:|---:|---:|---:|
| Literal sections | 128 | 127 | 42 | 31 | 54 (790 B) |
| Jump tables | 9 | 9 | 8 | 0 | 1 (16 B) |

- The jump table is 0x641f68..0x641f78 (4 cells) of the Serialize window 0x2edeef0. The jump-table packet
  [RE-007-i3916-risk-jump-tables](../RE-007-i3916-risk-jump-tables/README.md) could not pair it because its own packet
  has no compiled body.
- Negative result: at 0x7c8a4b the recorded literal of `node115-fp-w5-risk-4228bf0` is `MaxLeverage` and #115 has
  `RawLeverage`. The window's label (raw_leverage_ref_fmt) is right; the visitor-link option for it was compiled from the
  MaxLeverage twin, so its literal is not this function's. Not registered.
- "Other readers": a section is registered only if every registered code window that references an address in it is an
  untagged risk window (ownership.graph data references). 31 equal literals fail that and stay out.

Inference, not proof: owner = risk by readers. Not covered: windows with several symbol options, interior references
(addend other than -4), literals under 8 bytes.

## Reproduce

`python3 frozen.py` from the repository root recomputes everything and checks records.json, placed.bin and the shard.

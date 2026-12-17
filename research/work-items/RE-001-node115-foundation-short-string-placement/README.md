# RE-001 #3906 Foundation short-string panic records and placement

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `95060ba07207ba09508cf179e44ef7fb882bbeb7` plus the
[packer change](../../../src/node115-base/src/short_string.rs).
Can the existing 89-byte Wave 4 interval be placed without reading its instruction operands?

## Observations

The [earlier object](../RE-001-node115-shortstring-object-closure/results.json)
had two different panic records at line 21, columns 16 and 30. The indexed
expression and recursive product now yield line 52, columns 9 and 28.
With the path remap the filename bytes and both 24-byte records match,
including the zero pointer fields before dynamic relocation. Both source
R_X86_64_64 references select the unique filename at ELF VA 0x435643.
Filtering RELATIVE entries by that addend and exact payload resolves the
two records at 0x63fdc68 and 0x63fdc80. The third reference to this filename
at 0x63fdc50 has different coordinates.

The two panic entries come from the earlier Rust core helper comparisons.
Checking their complete linked bodies and searching the GOT by referent
gives unique slots for bounds (0x64df620), multiply (0x64df870) and the
packer itself (0x64e0fe0). The object supplies all five offsets, symbols,
kinds and signed addends. Each displacement is the selected slot or
record VA minus four minus the operand VA. The test zeros the complete
target packer in memory and still derives the same bytes. Only after
placement does the verifier compare against the real code and replay
the earlier operand checks.

| ELF VA range, exclusive end | Before | Placed |
| --- | ---: | ---: |
| 0x15472b0..0x1547309 | 69/89 | 89/89 |
| 0xca6ed8..0xca6ef0 CIE | 24/24 | 24/24 |
| 0xcb5d38..0xcb5d54 FDE | different CIE distance and initial PC | 28/28 |

The unwind header identifies the FDE. Its source relocation selects the
packer section. Recomputing the backward CIE distance and signed initial
PC leaves all CFA instructions unchanged. [Raw records](records.json)
and [placed code](placed.hex) replace one normalized candidate in place.
No masks, new denominator bytes or gate changes. The compiler-generated
location coordinates depend on the source line and column layout.

## Replay

From repository root on Linux x86-64 with Python 3.12.3, llvm-readobj
18.1.3 and rustc 1.95.0 (59807616e 2026-04-14), run the following.

```sh
p=research/work-items/RE-001-node115-foundation-short-string-placement
python3 -B "$p/verify.py"
python3 -B -m unittest -v tests.test_foundation_short_string_placement_115
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline runs](offline.log) include two fresh object builds and controls
for ambiguous or missing destinations, bad addends and shifted frame
addresses. Rust tests cover suffix indexing, zero extension, UTF-8 byte
limits and both panic paths. The verifier compiles the production module
with `--crate-type=rlib --edition=2021 --emit=obj -Copt-level=3 -Coverflow-checks=yes -Clto=thin --remap-path-prefix=src/node115-base=base`.
The original prelink object comparison did not link an allocator.
With the locked allocator packages cached, run a second comparison:

```sh
python3 -B research/work-items/RE-001-node115-foundation-short-string-placement/linked.py
```

[linked.py](linked.py) uses the calendar replay lock to obtain
tikv-jemallocator 0.6.0 and compiles the production module as an rlib
with embedded bitcode. It links the [two roots](linked.rs) using
edition 2021, opt-level 3, ThinLTO and checked overflow with save-temps.
The post-ThinLTO ET_REL object reproduces every field of the original
report, including the two panic records, the 28-byte FDE and the
89 placed bytes. Retaining only the recursive function produces the
same code but a 32-byte FDE with four trailing DW_CFA_nop bytes and a
different length field. That variant fails exact frame identity. No
padding is removed or added to either input.

Both comparisons assume the observed ELF layout. Reproducing the final
node link, panic runtime and the full intern caller at 0x1546aa0 remains
open. Neither captured executable nor the locally linked probe runs.

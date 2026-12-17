# RE-005 · #3912 · Place both #115 Signature serializers

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can other action writers predict the unresolved operands in the two
[independent Rust builds](../RE-005-i3912-signature-rmp-callees/README.md)?
All addresses are ELF virtual addresses.

## Evidence

- Change types: non-ui
- Test results: [Offline log](validation.txt) from Linux x86-64, Python 3.14, rustc 1.95.0 and pyelftools 0.33. Base `664fa14c2403950ded0f75179305eaa082f29961` plus this packet and the link test. All six signature tests passed.
- Proof of change: The two complete FDEs improve from 713 to 778 raw-equal bytes together, with zero final normalization and no added coverage. [Field report](placements.json) includes the original differences, outside references and rejected shifts. The registry retains both previous builds as prior candidates.
- Runtime logs: [Reproduction and negative controls](validation.txt). No captured binary was executed.

## Procedure and results

[compiler.py](compiler.py) reads the two independent Rust build pairs.
It extracts [.rela.text symbols and roles](compiler.json) without using
the earlier target comparison. [signature_placement.py](signature_placement.py)
erases all three 389-byte Signature FDEs, including the old `0x2dd2be0`
copy, in memory before placement. Filling them with zeros and again with
`ff` gives identical predictions. No witness overlaps a held function.

For each call or key, look for the nearest two different function starts
in the [serializer archive](../RE-010-alt-action-serializers/README.md)
with the same compiler reference role. Order by absolute distance then
lower address. Exclude Signature implementations. For calls require both
MessagePack struct header symbols in the peer. For keys require a one-byte
compiler literal. Check the extent, source digest and all non-relocation
bytes of each selected peer. Decode the first corresponding PC32 or
PLT32 field in each, check its literal or FDE, and require agreement.
The peers provide destinations only. No peer function is registered here.

Write each predicted signed displacement to its original Rust linker field,
relative to the following instruction. The key references resolve to the
actual byte address, including any section-relative symbol addend. Compare
the resulting [collection](collection.hex) and [sequence](sequence.hex)
instructions against the original FDEs only after both placements finish.

| Interval, end exclusive | Outside FDEs | Before | After |
| --- | ---: | ---: | ---: |
| `0x46e1500..0x46e1685` | 9 | 356/389 | 389/389 |
| `0x53d7120..0x53d72a5` | 6 | 357/389 | 389/389 |

For example, the two writers at `0x46d95c0` and
`0x46d9020` agree on `0x3d517e0` for the unsigned integer. The pair at
`0x53d2a50` and `0x53d1ee0` agrees on `0x57d00b0`. All 22 independent
eight-byte shifts failed. Corrupting one witness or repeating the same
witness failed for each of the eight roles per function. The older
`0x2dd2be0` copy is a real counterexample to generalizing this rule.
Its closest two map-header witnesses disagree. It receives no upgrade.

The association by distance is inferred. These predictions do not
identify the historical link order, establish the internal code of the
helpers or close the component identity gate. Matching the 626-byte
unsigned writer remains open.

## Reproduction

From the repository root, use the prior Rust harness and its pinned offline
dependencies. The two Python tests use only the checked-in evidence and ELF.

```sh
d=research/work-items/RE-005-i3912-signature-rmp-link
bash research/work-items/RE-005-i3912-signature-rmp-callees/build.sh
uv run --offline --with pyelftools==0.33 python -B "$d/compiler.py"
python3 -B "$d/signature_placement.py"
python3 -B -m unittest -v tests/test_action_wire_signature_rmp_link_115.py tests/test_action_wire_signature_rmp_callees_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

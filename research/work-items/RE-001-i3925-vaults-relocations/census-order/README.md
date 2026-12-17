# RE-001 #3925 · Wave 1 placement order

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `dba82df53ca269e66e579898747a55ef5c6aa3d6`. Static analysis only.

## What changed

The deterministic check failed at the first byte of the concatenated
placement. The live registry started the output at 0x23c7d60 instead of
0x28675e0. Comparing by ID and slicing each stream at its own offsets
gave identical bytes across all 113 bodies (21,597 bytes). All 113
records differed only in `source_offset`. The earlier exclusion list
also admitted 20 later windows, changing the scan from 129 to 149.

Use the eleven [source censuses](inputs.txt). The original 113 placements
are in byte census, serde ThinLTO, serde wave 2, serde wave 3, then debug
wave 1 order. Within each group use the source record ordinal from the
relocation pointer. The debug census shares some compiler offsets between
records, so the offset alone cannot specify their order. The 16 unplaced
inputs (6,209 bytes) cover serialization waves 2–5 and consolidation
waves 5 and 7. Their relative order has no observable output. The later
ser5 placement keeps its three replaced fields in `prior_candidate`.

The input SHA-256 in `wave1_windows` binds the sorted projection of all
129 IDs, bounds, target hashes, unlinked sources, census paths and
relocation references. The verifier computes the live predictions with
the existing held-out witnesses before comparing target operands.
The placement function never reads the archived answers to sort rows.
The separate `check.py` checks source file pins, row bounds, FDEs and
both body hashes before comparing the resulting ID list to the
authenticated archive. An initial check at 0x26a1b50 exposed the debug
schema's hexadecimal bounds and `body_*` fields. The check reads those
fields explicitly.

## Controls and limits

[Offline output](replay.txt) includes the original failure with checkout
prefix removed. Reversing the entire registry in memory reproduces the
three archived artifacts, all 113 delta offsets and all four surviving
pointers. The unit tests reject a missing unplaced input, duplicate input,
altered source digest and changed pointer. The complete summary, including
the scan count, is checked. The 357 shifted displacements and 113 corrupt
bodies still fail. All 113 reverse to the unlinked source.

Use the original `comparison.json` for counts. Its raw-byte counts are
20,170 before and 21,583 after placement, and the shift control changes
369 bytes. The original prose gives different figures. Neither the archive
nor that prose changed. The four remaining masks in this wave belong to
0x2881200, 0x4691380, 0x288dc50 and 0x4698010. This repair adds no
coverage, changes no registry owner and makes no identity claim.

## Reproduction

From the repository root, Python 3.12.3 with Capstone 5.0.7, run

```sh
p=research/work-items/RE-001-i3925-vaults-relocations
(cd "$p" && sha256sum -c MANIFEST.sha256 && cd census-order && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census-order/check.py" | cmp - "$p/census-order/inputs.txt"
python3 -B "$p/rebuild.py" --check
python3 -B -m unittest -v tests/test_vaults_i3925_relocations_115.py
```

For the full permutation control, reverse the loaded registry's
`windows` list in memory before calling `run_placement`. Check the same
three artifacts, then compare each delta source offset and each surviving
relocation pointer with its record index. No captured process ran.

# RE-001 · Node #115 L1Map entry references

Foundation utilities #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which references in `Entry::or_default` and `Entry::or_insert` can be predicted
without selecting a pair of Rust helpers by reading the caller's operands?

## Results

The [previous comparison](../RE-001-node115-l1map-pairs/linked-comparison.json)
tested 107 functions. Six already have complete independent placements. Keep
those six unchanged. Include **all** 62 multiple-pair matches and all 39
previously rejected functions. Of these 101, 98 use the default implementation
and three take a supplied value in the compiler probe.

| Field | Placed | Wrong | No unique prediction |
| --- | ---: | ---: | ---: |
| Bounds string, source location and expect slot | 303 | 0 | 0 |
| Two collection calls per function | 9 | 11 | 182 |

The 101 original whole-function ranges span 32,353 bytes, including 56 Wave 5
rows and 45 Wave 20 rows. Raw matches rise from 30,520 to 31,733. All still
require one or two four-byte call masks. No new ranges or exact functions.
The 193 unresolved fields include the 11 misses. The Foundation identity gate
remains open.

## Evidence and limits

* [build.sh](build.sh) rebuilds the two archived sets of Rust layouts with
  the original Rust 1.95.0 options. Running the historical harness against
  today's dependency graph failed under Cargo `--locked`. The script extracts
  only the required files from the original project revision into a fresh
  work directory. It checks the archived L1Map implementation, lockfile and
  replay script before building offline. The prior comparison and four binary
  archives must reproduce under the existing replay rules, including its
  checked compiler name mapping and CIE back-pointer exception.
* [rebuild.py](rebuild.py) checks three independent entry FDEs at
  `0x2424a20`, `0x3f14dc0` and `0x4da3d30`. The nearest one within 64 KiB
  supplies the bounds message, Location and expect slot. Each location
  references `base/src/l1_map/entry.rs` at line 64 column 17. The shared slot
  at `0x64df770` refers to `0x1680bd0`. The probe records a different source
  pathname at line 52 column 63. This compares the reference in the code.
  Source filenames and the data objects themselves remain separate work.
* Identify each caller by method and unlinked SHA-256. Preserve all 152
  compatible compiler layouts, including layouts whose other helper has
  zero candidates. The relocation symbols put the queue call first in four
  bodies and the tree call first in 97. For each helper, search complete,
  equally sized FDEs within 64 KiB of the corresponding witness call target,
  excluding all 107 callers. Mask only the compiler's own four-byte call and
  data relocations in the helper. Union the results for each operand across
  all layouts. Freeze every plan before comparing caller fields. The older
  trial lists are checked for agreement only after this step.
* Encode a prediction only for a singleton union or a witness diagnostic,
  using signed little-endian `destination - start - offset - 4`. Eight tree
  calls and one queue call agree. A singleton in this finite search can
  still be wrong. At `0x3f154c0` the predicted pair `0x370a290`, `0x454da20`
  disagrees with `0x3707410`, `0x4547d00`. [comparison.json](comparison.json)
  retains the ten failed trials as `rejected_hex` plus all observed targets,
  raw differences, masks and shifted-destination controls. In [placed.bin](placed.bin)
  every failed and undecided field retains the compiler's zero placeholder.
  Neither nominal type identity nor an exhaustive helper census follows.
* [previous.json](previous.json) preserves each original registration.
  Wave 20 verification rejected the new rows because the merge plan did
  not apply their placements. The same archived-row verifier now checks
  both the existing peer packet and these 45 rows (16,688 bytes). It still
  compares the entire registry subset and leaves all original census and
  skip records unchanged.

## Reproduction

Run from the repository root with full Git history for both indicated commits.
Only the independent Rust reconstruction and tests run. No captured binary runs.

```bash
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=.:tools
p=research/work-items/RE-001-node115-l1map-dispatch-references
out=work/3906-map-entry-fields
mkdir -p "$out"
git show d64240cf7f95109830ddee512d71fd7e3526bfe9:research/byte-windows.json > "$out/base.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" "$out/repeat"
python3 -B "$p/rebuild.py" "$out/repeat/work/output" "$out/base.json"
python3 -B research/work-items/RE-001-node115-wave20-consolidation/consolidate.py --verify
CARGO_TARGET_DIR="$PWD/work/3906-map-refs/cargo-tests" cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-base/Cargo.toml --test l1_map_occupied --test map_replacement --test map_removal
python3 -B -m pytest -q --tb=short tests/test_{l1map_dispatch_references_115,wave20_consolidation_115,node115_catalogue,first_party_byte_census_115,first_party_wave5_consolidation_115,foundation_closure_115,foundation_byte_matches_115,foundation_l1_map_byte_matches_115,map_function_references_115,base_foundation_map_115}.py
unset PYTHONPATH
make doctor verify catalogue-check reproduce
```

See [offline.log](offline.log) for both compiles, original blockers and controls.

# RE-002 #11364: padding-only unwind differences by object position

- **Component ID:** RE-002 build provenance / exception metadata; no acceptance gate.
- **Target:** Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Basis commit:** `467c448364caed6c41c5477f76e71466a83b009b`.
- **Bounded question:** for every row marked `padding` in the bulk comparison, which side has the four extra `DW_CFA_nop` bytes, and does final-object position alone explain the difference?
- **Claim status:** observations below are digest-checked against the target and committed candidate-record hashes. Object-position statements about fresh objects are direct observations. The original input-object offsets of linked node FDEs remain unresolved.
- **Scope:** the 149 `padding` rows at the basis commit. Call-site differences, equal records, unbuilt windows, new code windows, whole-section identity and acceptance gates are excluded.

## Result

All 149 selected candidate hashes equal the node record after exactly one four-byte padding transformation; no compared field other than the CFA tail differs, and the trimmed CFA programs agree.

| Direction | Rows | Meaning |
| --- | ---: | --- |
| `node-padded` | 70 | The node FDE carries the final-object marker; the selected rebuild record does not. |
| `rebuild-padded` | 79 | The selected rebuild FDE carries the final-object marker; the node record does not. |

The marked side is the final FDE of its input object. **The unmarked side may nevertheless also be final.** Final-position-only reasoning therefore does not explain every difference, and making a rebuild function final is not sufficient to guarantee equality.

The exact rustc 1.95.0 sysroot control contains 326 objects and 3,595 FDEs. All 215 FDEs with the extra four bytes are final in their object; zero marked FDEs occur elsewhere. This validates the marker rule used above, but does not imply that every final FDE needs extra bytes.

### Direct rebuild observations and the counterexample

Five selected candidates were rebuilt on Linux with rustc/cargo 1.95.0. Their code outside relocation fields, selected record hash and padding-only cause all reproduced. `rebuilds.json` retains the object names, FDE positions, section offsets and record sizes.

| Node function VA | Direction | Rebuild FDE position | Rebuild marked | Observation |
| --- | --- | ---: | --- | --- |
| `0x15472b0` | rebuild-padded | 1/1 | yes | Sole and final FDE; offset 24, 32-byte padded record. |
| `0x1454c30` | node-padded | 19/33 | no | Non-final candidate. |
| `0x2f1e360` | node-padded | 19/33 | no | Same selected compiled twin as `0x1454c30`. |
| `0x5cf0700` | node-padded | **25/25** | **no** | Final but already aligned counterexample. |
| `0x2f1da70` | node-padded | 33/36 | no | Non-final candidate. |

At `0x5cf0700`, the rebuild FDE starts at `.eh_frame` section offset 1384 and has a 64-byte CFA tail. Its unpadded record is `16 + 64 = 80` bytes, so it ends at 1464, already divisible by eight. It is final and correctly has no extra four bytes. The node record has a 68-byte CFA tail. The linked node FDE VA does **not** recover its original input-section offset, so the node's linked VA modulo eight is not evidence of the original padding requirement.

Two other selected candidates from harness 40 (`0x47510a0` and `0x5cae530`) did not reappear in the fresh build. They remain classified by the digest-checked static transformation, but have no fresh object-position observation here.

## Reproduce

Run from the repository root on Linux with rustc/cargo 1.95.0. The target is parsed statically and is never executed. Rebuilds emit relocatable Rust objects only; the configured linker is `/usr/bin/true`, and no compiled harness is run.

```sh
p=research/work-items/RE-002-i11364-padding-positions
python3 $p/padding_positions.py --check

# Optional fresh-object cross-check; rewrites rebuilds.json with raw observations.
python3 $p/padding_positions.py --rebuild --report

# Existing bulk-ledger and corruption controls.
python3 research/work-items/RE-002-node115-unwind-comparison/compare.py --header --check
python3 -m unittest tests.test_unwind_comparison_115 -v

make verify test catalogue-check
make catalogue
```

Validation at the basis commit: `make verify` passed. The five focused unwind tests and the packet check passed. The full sequential `make test` was canceled after 21 of 3,296 files; its one failure was the missing generated `work/index/node-115-fde.tsv`, and `tests.test_abci_closure_115` passed after `make fde-index`. No full-suite pass is claimed. `make catalogue-check` reports the basis's pre-existing stale `research/catalogue/byte-coverage.json`. Running `make catalogue` produced unrelated generated drift, which was restored rather than included here.

`--check` authenticates the full node through `load_target()`, recomputes all 149 candidate transformations and hashes, checks the committed tables, verifies the final-unmarked counterexample arithmetic, and reruns the sysroot padding-rule census. `results.tsv` uses hexadecimal node ELF VAs; `rebuilds.json` stores decimal JSON integers for VAs and offsets. `summary.json` binds the source `results.tsv` by SHA-256.

## Implementation and comparison

No node implementation or registry window is added. No raw or normalized code-match denominator changes. The script reuses the existing static ELF/FDE/LSDA reader and the existing harness build functions; it does not change the comparator. Fresh objects are inspected before the existing build cleanup removes them. `MANIFEST.sha256` binds this packet's narrative, script and raw outputs.

## Limitations and next question

The 149 direction classifications and record-hash checks are complete at the basis commit. Only five candidates have fresh object-position observations; the other 144 are not claimed as directly rebuilt. The analysis does not recover original node input-object boundaries beyond the final-FDE marker, and an unmarked FDE cannot by itself distinguish final-aligned from non-final position. No component gate or whole-ELF claim advances.

Next bounded question: extend the fresh-object census to the remaining selected harnesses and determine which node-padded cases stay different even with an aligned final rebuild FDE, before using these marks as codegen-unit border evidence.

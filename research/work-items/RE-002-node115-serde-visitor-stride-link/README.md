# RE-002 · Predicting Serde anchor placements from a different anchor

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The input registry is from `e4b1cfe127f3fee788311e299ebbef18ffa5d767`.

The [first caller comparison](../RE-002-node115-serde-visitor-link/)
reserved a method per dispatcher. Using the other predicted methods to
place that original anchor would risk circular evidence. Instead, can
a different unresolved anchor in the same contiguous run predict the
placement? The [comparison](linked-comparison.json) confirms 441 whole
functions across 53,098 bytes without masks. The same source sections
agreed at 44,843 positions before linking. The net increase is 8,255.

| Cohort | Count |
| --- | ---: |
| Remaining visit_bool or visit_bytes caller anchors | 1,308 |
| Held as potential witnesses | 476 |
| Tied nearest witnesses | 34 |
| Invalid predicted expected-value tables | 15 |
| Rejected complete predictions | 342 |
| Exact visit_bool | 210 |
| Exact visit_bytes | 231 |

## Inputs and method

Start with the 3,351 placements still open in the two serde_core 1.0.229
censuses after the [branch comparison](../RE-002-node115-serde-visitor-branch-link/).
Keep only the two method classes above among the original direct-call
anchors. Reuse the [run definition](../RE-002-node115-serde-visitor-runs/)
based on the complete FDE extent, identical method and 16-byte alignment.
Unlike the earlier two-endpoint interpolation, this predicts signed
displacements from just one reference, including the ends of runs.

1. Take the second eligible position and every third thereafter in each
   run as witnesses. Keep singletons. Among these positions choose the
   nearest by index in the full run. Skip ties. The spacing is a hypothesis
   developed on this target after exploring multiple strides.
2. Clear all 798 candidate FDEs at once before reading any witness. Check
   the witness body against its compiled section and all five relocations.
   Check the independent Unexpected slot, format template, display thunk,
   error constructor and expected-value table.
3. Add 32 times the signed distance in the run to the witness table
   address. Require a zero drop field, zero size, unit alignment and
   a relocated formatter referencing expectation data. Keep the other
   four destinations fixed. Place the five signed PC-relative fields in
   the candidate section. All placements are fixed before comparison.
4. Compare the entire candidate body against #115. Shifting each of its
   five destinations by eight rejects every successful prediction across
   2,205 controls. The [exact archive](linked-code.bin) contains 268
   defaults and 173 layout methods. [Failed placements](rejected-code.bin)
   retain 42,134 bytes with 627 differing positions. Never retry a failure
   with a second witness. Only whole matches enter the registry.

This measures within-image placement. Table order is inconsistent across
runs, as the failed predictions show. Concrete visitor types, helper
identity beyond the specified checks and whole-crate equivalence remain
open. The original reports and failed trials retain their own meaning.

## Replay

The [offline log](offline.log) records both the locked build replay with
cached Cargo artifacts and the archived-section replay. Use the earlier
[compiler and cache inputs](../RE-002-node115-serde-visitor-link/) for
the three harnesses with Rust 1.95.0. The source sections retain the
[upstream MIT license](SERDE-LICENSE-MIT). No captured program runs.

```sh
p=research/work-items/RE-002-node115-serde-visitor-stride-link
python3 -B "$p/rebuild.py" --build-dir work/visitors-build
python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

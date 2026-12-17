# RE-009 · Issue #3923 · Owned-group and batch-vector placement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `fc3b3c5f7fdd8968b08d81de4e718115c9014a47`.
The question is which functions and GOT slots the owned-group bodies reach,
and which of them can be linked without reading their own operands.

## Method

The compiler bodies are the archived objects of the
[owned-group](../RE-009-node115-abci-group-identity/) and
[batch](../RE-009-node115-abci-hash-batch-identity/) packets.
[place.py](place.py) predicts each destination from the first rule that applies:

| Rule | Evidence | Right | Wrong |
| --- | --- | ---: | ---: |
| plt_import | ELF `.rela.plt` stub for `_Unwind_Resume` | 64 | 0 |
| unique_body | one FDE in the ELF holds the callee's compiled body, relocations masked | 11 | 2 |
| nearest_caller | a different function's operand for the same compiler symbol and relocation kind | 407 | 30 |
| nearest_body | closest of several FDEs holding the callee's compiled body | 5 | 0 |
| none | no evidence | 0 | 23 |

All predictions are fixed before any comparison. The linker writes S + A − P
with A = −4 over zero compiler placeholders.

## Result

35 of 61 complete FDEs are raw-equal with no remaining mask, 6,840 → 7,579
bytes. **Five are first-party ABCI bodies (1,200 bytes). The other 30 are
rayon, core and alloc specializations** and keep their dependency tags, so they
add nothing to the first-party count. The other 26 FDEs stay as they were.
[records.json](records.json) lists every unresolved or mispredicted field.

## Limits

* nearest_caller is the weakest rule and carries most fields. It reads operands
  of other functions in this same family, and two functions can be each
  other's witness. It shows that callers of one compiler symbol agree on a
  destination. It does not identify that destination's source.
* The rules were chosen while these functions were known. The table includes
  every miss. A window is accepted only if all of its fields are right.
* Both unique_body misses are the first call of the two `map_group` closures
  (0x5618890, 0x5618990), whose native collector has no compiled match. Another
  packet already places those closures.
* The status payload is synthetic. Names of its destructor carry no native type.
* Text only. LSDA, unwind metadata and the remaining 26 bodies are open.
  No gate changes.

## Evidence

- Change types: non-ui
- Proof of change: 35 registered windows lose their relocation mask. The previous candidates are retained under `prior_candidate`.
- Test results: [Offline log](offline.log). The live rebuild reproduces all 61 archived bodies, relocations and symbols. Only the path-dependent `.llvm.<module>` suffix is ignored.
- Runtime logs: [Offline log](offline.log). Only the local Rust probes and their tests ran. The captured node was never executed.

[Tests](../../../tests/test_abci_group_placement_115.py) blank each accepted
function in the ELF image and require unchanged predictions, shift every
destination (the old mask accepts each wrong link, raw comparison rejects it),
flip opcodes, and reject dirty or missing fields.

```sh
p=research/work-items/RE-009-node115-abci-group-placement
python3 -B "$p/place.py" --rebuild
python3 -B -m unittest -v tests/test_abci_group_placement_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

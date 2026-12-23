# RE-011 #3918 · Which transient callbacks have cleanup landing pads?

HyperEVM (evm), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1c50ff5542e028bad5d4704390e6539b494de217`. Static ELF VAs.

## Reproduce

Use the [locked offline builds](../transient-insert-3918/README.md)
from the parent harness (release, -Csave-temps, rustc 1.95.0 59807616e).
From repository root with Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7:

```bash
q=research/work-items/RE-011-node115-journal-checkpoint-revert/reserve-landing-pads-3918
python3 -B "$q/pads.py" work/i3918build work/i3918b >work/pads3918b.json
diff -u "$q/results.json" work/pads3918b.json
```

## Evidence and comparison

[Cleanup](../reserve-cleanup-3918/README.md) identified guard calls
without establishing which call sites unwind to them. Follow each
.eh_frame_hdr entry to its FDE and language-specific data area (LSDA)
in .gcc_except_table. [Raw records and decoded routes](results.json)
agree across both builds. Offsets below are decimal from the function
start and intervals exclude the upper bound.

| Function VA | FDE VA | LSDA VA | Protected range | Call → pad → first call in pad |
|---|---|---|---|---|
| 0x5be0cb0 | 0x13c8e3c | 0x3fcfc8 | 256..269 | 265 → 780 → 788 |
| same | same | same | 783..793 | 788 → 801 → 801 |
| 0x5be12a0 | 0x13c8e8c | 0x3fcfec | 629..639 | 634 → 1062 → 1070 |
| 0x5be16e0 | 0x13c8ee0 | 0x3fd004 | 629..639 | 634 → 1062 → 1070 |

Thus the indirect rehash callback has a cleanup route to the scan
guard. The guard call itself has action index 1 and a separate pad.
Both direct growth hash calls have cleanup routes to the resize guard.
This describes metadata even if a particular call never throws.

All ten call-site entries agree. 74/74 raw table bytes match (32+21+21,
excluding trailing alignment and any data beyond the type table base).
218/248 FDE bytes agree directly. All 212 bytes outside three four-byte
fields per frame agree. Check the signed PC-relative initial location
at +8 and LSDA at +17 against each image. The CIE reference at +4
remains placement-dependent. No mask on call frame instructions.

Three one-byte pad shifts decode successfully but fail the expected
route check. Swapping the two reserve records passes LSDA comparison
in both directions. The frame instruction stream rejects each swap at
FDE +56 (0x27 storage versus 0x2c address).

Propose the three LSDA slices for data registry overlap review only.
No new text, CIE or personality identity, runtime execution, exception
filter semantics or gate claim. Next compare the referenced CIE and
its indirect personality binding across both images.

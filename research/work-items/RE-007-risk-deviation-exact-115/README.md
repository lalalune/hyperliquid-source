# RE-007 #3916 · Reference oracle deviation evaluator, whole extent

- Component: `risk`. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Question: which source shape gives the evaluator at ELF VA `0x366e7a0` its
  complete 1,073-byte extent? Earlier probes stopped at
  [1,016](../RE-007-risk-oracle-margin-deviation/) and
  [1,065 bytes](../RE-007-risk-deviation-115/).
- Result: one complete FDE, `0x366e7a0..0x366ebd1` (file `0x366d7a0..0x366dbd1`),
  **1,017/1,017 bytes equal outside 14 four-byte relocation fields**, 1,021/1,073
  raw. It replaces the extent-mismatch row. No component gate changes.

## Observations

The earlier packets describe the caller, the seven calls and the seven literals.
Two details of the target were still unexplained.

* `0x366eb84..0x366eb87` copies the active flag and inverts it **before** the tracker
  call at `0x366eba7`. `0x366ebae..0x366ebba` then forms `8 | (al != 2 | !active) << 2`.
* Both hit paths reload the request price into RSI (`0x366ea8e`, `0x366eaba`)
  and test it there, before the stored price at `0x366eac8`.

## Implementation

[evaluate.rs](evaluate.rs) changes two places of the 1,065-byte source.

* The pair `(active, 12)` exists before the tracker call. Its second field becomes 8
  when the tracker returns two and the flag is set.
* The lookup returns the price itself (`Option<u64>`), and the deviation
  `max / min - 1` is a separate inlined function.

Inference: the original has this evaluation order. Function names, field names and
the meaning of codes 8 and 12 are not established by the bytes.

## Comparison

[verify.py](verify.py) builds with the `books`, `tracker` and `fixtures` sources and
applies the checks of RE-007-risk-deviation-115: whole symbol against whole FDE,
each field's kind and addend, all seven destinations, both GOT addends and
seven literals. The CIE and the 76-byte FDE equal the target after placement of the
CIE distance and start address. There is no LSDA. Two clean builds agree.
The 768 evaluator and 576 tracker cases pass on the linked rebuild, with
local doubles for the helpers. The captured node is not executed.

Every one-byte target change, truncation, extension and changed relocation is
rejected. Six changed sources fail the fixtures. Removing only the
zero test of the request price is not such a control: the quotient is then
infinite or NaN and never below the threshold, so behavior is the same.

## Reproduce

Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc 1.95.0 (59807616e, LLVM 22.1.2),
from the repository root with `work/` present:

```sh
p=research/work-items/RE-007-risk-deviation-exact-115
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B -m unittest tests.test_risk_i3916_deviation_exact_115
```

## Limitations

The policy lookup, table resolution, error cleanup, removal and tracker bodies are
separate functions; only their edges are checked here. Layout stand-ins model the
fields that are read. The original Cargo graph and linked placement stay open.
Next: the mark clamp at `0x38ba5d0`, the remaining extent mismatch of this component.

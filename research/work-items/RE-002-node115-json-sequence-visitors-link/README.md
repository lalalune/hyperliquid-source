# RE-002 · JSON vector sequence deserializers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 3 matrix](../RE-002-node115-thinlto-wave3-census/w3_matrix/)
and [Wave 20 A](../RE-005-node115-wave20-serde-json-a-census/)
probes supply four complete serde_json deserialize_seq methods.
[Compiler identities](windows.json) describe candidate layouts. The
514-byte body has 21 possible source symbols in these two codegen
units. Each 515-byte variant has one. Element widths are observable
in the cleanup arithmetic. The concrete types remain unidentified.

| Start | Bytes | Element width | Visitor | Result drop | Expected table |
| --- | ---: | ---: | --- | --- | --- |
| 0x525e280 | 514 | 16 | 0x58cc2e0 | 0x525b6b0 | 0x64a4278 |
| 0x525e490 | 514 | 16 | 0x58cca80 | 0x525b6b0 | 0x64a4298 |
| 0x525e990 | 515 | 72 | 0x58c4320 | 0x525bb10 | 0x64a42d8 |
| 0x525f1e0 | 515 | 48 | 0x58d1700 | 0x525ba40 | 0x64a4338 |

## Independent placement

Exclude all four intervals. Decode the neighbouring wrappers at
0x525e070 and 0x525eba0 and require agreement on five calls and three
Location references. Combine these with the [external bindings](../RE-002-node115-thinlto-external-slots-link/).
Link each compiler Result cleanup against every other FDE of its own
size. Each has one complete match. Extract the element size multiplier
from the compiler's cleanup instructions.

The wrapper at 0x525e6a0 identifies sequence lookahead. Search all
disjoint 301–549 byte FDEs for a direct call there and two allocator
paths encoding equal strides. Six candidates survive, with widths
4, 16, 16, 20, 48 and 72. Match by element width and use increasing
address order within the 16-byte pair. The latter is an empirical
placement rule. The swapped calls both fail the raw comparison.

Check the separate Expected array by decoding LEA instructions in
0x525e070, 0x525e6a0, 0x525eba0, 0x525edb0 and 0x525f3f0. Each interval
between table references contains one 32-byte entry per intervening FDE.
Verify the original compiler table layout and the relocated formatter
pointing to 0x5941d10, which loads the ten bytes `a sequence`.

All 21 external witnesses remain uncredited here. The Location pointers
are exact in the four code bodies. Their data differs. The compiler
read.rs location is line 597 column 9 with a 94-byte path. The target
uses line 570 column 9 with a 60-byte path. Both de.rs locations use
line 1750 column 17 and their path lengths differ by 34 bytes. The
[comparison](linked-comparison.json) retains both records.

## Results

Compiler bytes agree directly on 1,744 bytes. Resolving 40 PLT32,
24 GOTPCREL and 16 PC32 fields gives **2,058 of 2,058** without masks.
The CIE, FDE and all 224 exception-table bytes agree. Each shifted start
and single-byte perturbation fails the comparison or invalidates a
relocation. Shifting every binding separately by eight gives 82 differing
bytes in 80 trials. All 712 alternate bindings fail with 2,082 differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and the two cached locks.

```sh
set -e
p=research/work-items/RE-002-node115-json-sequence-visitors-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects" --sja "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two paired object roots. Neither
harness nor node was executed. Other variants, helper implementations,
data identity and whole-ELF equivalence remain open.

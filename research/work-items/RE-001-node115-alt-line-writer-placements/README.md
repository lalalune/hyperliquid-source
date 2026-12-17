# RE-001 | Shared callees of the record and line writers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue #3906. Static reads only.

Three packets rebuilt 81 writer functions with every relocation field open:
[latency records](../RE-012-node115-abci-latency-record/),
[JSON lines](../RE-012-node115-json-line-writer/) and
[tuple lines](../RE-012-node115-tuple-line-writers/). This packet links their
compiled bodies. It places 797 of 887 operands. Raw-equal bytes rise from
31,935 to 34,970 of 35,260. The timed append at 0x14c37f0 and the flush at
0x1546a70 are now equal in full.

## Rules

| Rule | Operands | Source of the address |
| --- | ---: | --- |
| identity | 537 | The callee has its own matched window, or the append is the only function with its compiled shape. A GOT field needs the only slot holding that function. |
| import | 91 | Dynamic symbol name, or the only `.plt` stub for `_Unwind_Resume` |
| nearest | 78 | Closest function with the compiled shape of a unit-local drop |
| held-out | 91 | The same callee read from other writers only, which must agree |

[rebuild.py](rebuild.py) names the packet behind each identity. All
predictions are complete before a writer is compared. Every placed field
agrees with the target and fails when moved by eight bytes. The second
closest copy fails for all 78 nearest operands.

## Open

The registry row of 0x51c9a70 keeps its
[earlier placement](../RE-012-i3927-node-runtime-relocations-wave3/). The other
80 rows use this packet.

The 90 masked operands include the `put<T>` call of 37 record writers and the
37 serializer calls of 36 line writers. These depend on record types that the probes
replace, so most windows are not raw-equal. The constants, histogram and write calls
of 0x51c9a70, five `BufWriter` drops and one hex helper are also open.

The nearest rule is a locality heuristic checked on this artifact. It does not
prove unit boundaries. Equal bodies cannot separate identical generic
instances. The Rust source and compiler objects belong to the three packets
and did not change.

```sh
python3 -B research/work-items/RE-001-node115-alt-line-writer-placements/rebuild.py
python3 -B -m unittest discover -s tests -p test_node115_alt_line_writer_placements.py
```

[offline.log](offline.log) is the raw output of the two commands above. The placed fields are predictions
from this artifact's layout, not the output of a link; see the policy note at the top of that log.

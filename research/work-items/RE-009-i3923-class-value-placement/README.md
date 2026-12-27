# ABCI class-value placement (#3923)

The two class-value functions in Linux node #115 have different exchange
layouts. The original Rust objects and their independent builds are in
[RE-009-node115-class-value](../RE-009-node115-class-value/). This packet
retains both objects in the registry as prior candidates and places their
relocations without changing the other bytes.

| Start | Size | Before | After | Gain |
| --- | ---: | ---: | ---: | ---: |
| 0x5575680 | 2,269 | 2,042 | 2,269 | 227 |
| 0x5575f60 | 2,269 | 2,045 | 2,269 | 224 |

## Prediction

The raw objects differ in 15 memory displacements and two immediate
operands. In every case the second value is larger by 0xb70. All 68
field positions, relocation types, addends and symbol roles agree after
removing Rust symbol hashes, anonymous object hashes and ThinLTO suffixes.

For each direction the predictor receives the unlinked object, the
other function's linked bytes and the read-only data section. It has no
argument for its own linked body. Each of 67 peer fields recovers S
from the signed displacement and the peer field address. The linker
writes S + A − P at the new location. For a GOT operand S is the slot.
All four references to DEFAULT must resolve to the same symbol including
the two with addend 116 instead of −4.

The PC32 field at +30 needs its own jump table. Scan the aligned words
in .rodata and require a unique base where all five signed offsets lead
to the compiled branch offsets in order. Each function is checked only
after its own prediction. The bidirectional test uses two observations
from one capture. It is target-assisted placement, not an independent
whole-node link. It gives no new function, callee equivalence, runtime
or gate claim.

## Replay

From the repository root with the pinned node, Python test dependencies
and Rust 1.95.0 on Linux x86-64, run

```sh
python3 -B research/work-items/RE-009-node115-class-value/verify.py --rebuild --controls
python3 -B research/work-items/RE-009-i3923-class-value-placement/verify.py
python3 -B tools/run_tests.py tests --only tests/test_abci_class_value_placement_115.py
```

The verifier reads the capture as data. Neither the node nor the
class-value probe needs to run.

## Apply-block records in the same shard

The previous candidate file in RE-009-i3923-apply-block-pair-115
contained five extent mismatches. Two have since been superseded by
the current apply-block bodies, which retain the older records under
prior_candidate. The catchup layout and both collectors remain
extent mismatches. Restoring those three rows gives them no byte credit.

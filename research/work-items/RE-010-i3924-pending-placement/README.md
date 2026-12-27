# Pending transaction check placement for #3924

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [original Rust packet](../RE-010-node115-pending-evm-tx-check/)
stores two 1,329-byte bodies in sequence. Its second body used destinations
read from the node. The new replay predicts that same body without passing
the function text, its placement plan or the second body to the predictor.
The registry points at offset 1,329 and preserves the first candidate.
Raw equality increases from 1,270 to 1,329 bytes. The FDE spans
`0x4210fa0..0x42114d1`.

| Compiler offsets | Source of symbol addresses |
| --- | --- |
| 77, 242, 813, 829 | [Pool lookup](../RE-001-node115-evm-pool-lookup/) at 0x4210e00, operands 131, 224 and 325. Both transaction hash calls use the same helper. |
| 468, 474, 553, 664 | [Day comparison](../RE-001-i3920-dexreg-within-day/) at 0x3be11d0, operands 33, 39, 132 and 238. Check the shared floating point value against compiler data. |
| 731, 738, 745 | Unique 12-byte maximum in .rodata, with three different compiler addends. |
| 887 | Unique aligned table whose five signed offsets reach the compiler's case labels relative to the table base. |
| 935 | Five copies of the compiler's value table exist. Choose the unique closest to the case table. This is a build-specific heuristic. |
| 1063, 1249 | Unique slot for compiler-builtins __udivti3 at 0x63efec0, identified by node115-std-63efec0 in dep-other.json. |

Each field is a signed little-endian 32-bit symbol address plus addend minus
field address. Peer roles and the proximity rule were selected after studying
this build. The result is target-assisted. It does not establish independent
link order, equivalent helper implementations, behavior or the identity gate.

Run from the repository root with the pinned artifact installed as data.

```sh
python3 -B research/work-items/RE-010-i3924-pending-placement/verify.py
python3 -B -m unittest discover -s tests -p test_pending_placement_115.py
```

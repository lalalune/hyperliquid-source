# RE-009 #3923 · The two-map visitor at 0x6430200

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. The verifier reads the captured ELF as data.

The [two-map model](../RE-009-node115-abci-two-maps/README.md) already
has a transparent Both wrapper over two map entries. Each entry contains
a vector and a u64. The two map calls use offsets 0 and 32. The new adapter
implements Visit using the model's forward and allocate operations.
It contains no numeric layout, addresses or target bytes.

The relocation in as_visitor selects a single 40-byte object in the
Rust build. Its two literal words are the receiver size (64) and alignment
(8). The remaining words are zero in both files before dynamic relocation.
At 0x2456856 the eight-field parent uses a RIP-relative LEA to name
0x6430200. The parent digest and slots follow the prior two-map evidence.

| Offset | Rust object relocation | Node RELATIVE addend |
| ---: | --- | --- |
| 0 | Both drop glue | 0x242d670 |
| 24 | Visit::visit | 0x2330440 |
| 32 | Visit::children | 0x23303f0 |

The compiler supplies the slot locations and roles. The addresses come
from the target's dynamic relocations. File-byte equality alone would
miss a redirected slot. These checks establish one descriptor layout,
without claiming destructor equivalence or a component gate.

## Reproduce

From the repository root with Linux x86-64 rustc 1.95.0 and pyelftools installed, run

```sh
python3 -B research/work-items/RE-009-i3923-two-map-descriptor/descriptor.py
python3 -B tools/run_tests.py tests --only tests/test_abci_two_map_descriptor_115.py
```

The verifier compiles twice in separate temporary directories. The tests
also change each file byte, change the position, kind and addend of each
relocation, and redirect the parent reference. All 50 variations must fail.

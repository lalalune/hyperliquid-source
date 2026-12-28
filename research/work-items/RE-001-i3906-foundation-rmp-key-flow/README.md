# RE-001 #3906 · MessagePack key copies at 0x5970900 and 0x5973d20

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Non-UI change. The scope is two open map visitors
in the [Foundation inventory](../RE-001-node115-foundation-binary-inventory/).

Do the register differences observed for the [User reader](../RE-005-i3912-seqmap-fee-readers/)
change the key written to the row? Does the longer key label in a second
reader identify a different key layout?

| #115 reader | Literal | Value call | Growth via GOT | Constructor | Bytes outside relocations that differ |
|---|---|---|---|---|---:|
| 0x5970900 | CValidator | 0x4b6a360 | 0x43bd400 | 0x4daef10 | 21 of 1,220 |
| 0x5973d20 | User | 0x4ba2ce0 | 0x43bbe90 | 0x4dbcd40 | 19 of 1,301 |

## Observations

Both visitors call 0x479cce0 with different labels. Each requires result
tag 9 and moves bytes 0 through 19 from the key result at rsp+0x39 into
the same positions in a 56-byte row. The preallocation limit is 0x4924
rows, the integer quotient of 1 MiB by 56. Both error paths reference
`duplicate key` at 0x9385ec. The constructors are the two 441-byte
`from_unique_rows` candidates in the inventory.

The [compiler records](objects.json) give complete symbol bytes, fields and
unwind data. The [differences](differences.json) show all 24 destinations
in field order, every remaining unequal byte offset and the instruction
pairs (compiler first). Both comparisons isolate 12 changed instructions.
Three spills and their reloads carry key bytes 0, 2 and 7. Three register
loads and their stores carry bytes 8, 9 and 10. Changes in instruction
length move some adjacent instruction starts. No instruction was rewritten.

[Replay](replay.py) compares all 1,268 and 1,349 bytes excluding only
the four-byte fields at two PC32, five PLT32 and five GOTPCREL sites per
function. It resolves the signed displacements, follows GOT slots and
compares all four compiler literals with the linked data. The range,
CFA program, CIE, personality, LSDA and type records match exactly with
the address normalization of [unwind_compare_115.py](../../../tools/unwind_compare_115.py).
There is no padding adjustment. Absolute addresses of the unwind records
are outside this comparison.

## Inference and bounds

The [byte trace](rmp_key_flow.py) labels the 20 bytes after the key call,
takes the successful key and value branches, and follows both the growth
and spare-capacity paths until the length increment. It checks the order
of all 20 labels and full row write coverage on both sides. It assumes
the SysV callee-saved registers survive, the value call can overwrite the
result area at rsp+0x38 and growth can update the vector at rsp+0x80.
The trace treats all non-key bytes as unknown. It does not infer value
equality, error behavior or callee equivalence from key preservation.

[read.rs](read.rs) instantiates the [existing hinted map](../RE-001-node115-foundation-rows-hinted-second-copy/harness/)
with two [candidate value types](rowlib.rs). Their source names and fields
remain hypotheses. Without the two dependency vector push instantiations,
the compiled extents were one byte short at 1,267 and 1,348. Neither final
comparison qualifies for code registration. The two frame comparisons are
conditional on this pairing and stay outside the exact-code unwind total.

## Reproduction

From the repository root, with the pinned artifact, Rust 1.95.0 and Capstone,
run the following commands. The build uses the vendored workspace offline
and emits objects without executing either the visitors or the captured node.

```sh
p=research/work-items/RE-001-i3906-foundation-rmp-key-flow
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_rmp_key_flow_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) includes a clean build comparison, saved
record replay and corruption controls for spill aliases, registers, stride,
relocation placement, literals and exception data.

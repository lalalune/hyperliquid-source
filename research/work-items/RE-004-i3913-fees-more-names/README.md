# RE-004 #3913: more decoders with the type names of #115: MmFees, StakeDiscount and SubBuilder

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
rustc 1.95.0, `--target x86_64-unknown-linux-gnu`, offline. Nothing is linked or run.

## Question

These windows had bodies from records with stand-in names. The relocation packets left the fields with the names open, and later packets filled them with the destinations read from #115,
without saying what the compiled operand reached. Do the same library functions, compiled for records with the names of #115, equal it with every constant?

## Result

Yes, for 12 windows (20,528 bytes, 501 relocation fields). Compiled constants are equal, except 5 jump tables, which the relocation engine checks by their entries.

| function | windows | bytes | objects |
| --- | --- | ---: | --- |
| MmFees from a byte sequence (MessagePack) | 0x1803930, 0x2f880f0, 0x47dacb0 | 132 | seq |
| StakeDiscount from a byte sequence (MessagePack) | 0x180c300, 0x2f910b0, 0x47e3ab0 | 273 | seq |
| SubBuilder from buffered content, 3,564 bytes | 0x2041770, 0x3995890, 0x572a570 | 3,564 | content-16 |
| SubBuilder from buffered content, 3,209 bytes | 0x20b0e70, 0x3a15da0 | 3,209 | content-16 |
| SubBuilder from JSON, second band | 0x40b1dc0 | 2,203 | json-second |

| objects | source | change |
| --- | --- | --- |
| seq | `RE-005-node115-wave20-serde-core-census/harness` | records with the names are added; `Boms` and `Discount` are newtypes |
| content-16 | `RE-002-node115-deps-wave-content`, 16 codegen units | `BuilderShare` becomes `SubBuilder` |
| json-second | `RE-010-alt-trading-state-json-decoders`, feature `second` | names of `RE-004-i3913-fees-right-names`, serde_json 1.0.152 |

## Limits

- Names were read from #115 and written into the source. Their equality is no evidence of its own; the code follows from the kinds and the order of the fields.
- The code of the three `StakeDiscount` windows does not tell the newtype fields from the one-variant enums of the older harness: both are in `names.py` and both match. The newtypes are what the JSON decoders of #115 have.
- Several windows are compiled copies of one function. The packet has one body for each and does not explain why the node has several.
- The feature `second` of the JSON harness changes how an I/O error is dropped. It is a shape that the older packet needed, not a finding about the node.
- `NonceSetDe` at 0x2923ef0, 0x4227fe0 and 0x5b07dc0 is not here. In these harnesses the function is inlined into its callers (`names.py` keeps the attempt).
- The objects came from the same commands in the work folder; `build.sh` in this form was written afterwards. Each source was built once.

## Reproduce

```sh
P=research/work-items/RE-004-i3913-fees-more-names
python3 $P/census.py --check
CARGO_TARGET_DIR=/tmp/t $P/build.sh /tmp/objects && python3 $P/census.py --objects /tmp/objects   # writes records.json and bodies.bin again
python3 -m unittest tests.test_fees_more_names_115
```

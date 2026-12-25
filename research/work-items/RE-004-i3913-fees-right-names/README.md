# RE-004 #3913: JSON decoders of fee and builder records with the type names of #115

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
rustc 1.95.0, `--target x86_64-unknown-linux-gnu`, offline. Nothing is linked or run.

## Question

The relocation packets of #3913 left fields open where #115 has the name of another type than the source of the body. Do the same library functions, compiled for records with those names, equal #115 with every constant?

## Result

Yes, for 10 windows (5,660 bytes, 125 relocation fields). All compiled constants were compared and equal: type names, field lists, message templates and library Locations.

| function | windows | bytes |
| --- | --- | ---: |
| SubBuilder from JSON | 0x1ea1a00 | 2198 |
| Option<FeeTiers> from JSON | 0x22a71e0 | 410 |
| Option<StakeDiscountTiers> from JSON | 0x22aa1d0 | 386 |
| Vec<MmFees> from JSON | 0x267bab0, 0x38aaac0, 0x58cca80 | 352 |
| Vec<SubBuilder> from JSON | 0x2684070, 0x38ac6b0 | 382 |
| Vec<VipFees> from JSON | 0x268d6a0, 0x38a8ea0 | 423 |

`names.py` edits the harness of `RE-010-alt-trading-state-json-decoders`: `BuilderShare` becomes `SubBuilder`, and `MmFees`, `StakeDiscount`, `FeeTiers` and `StakeDiscountTiers` are added.
`VipFees` was there. The older bodies came from records of the same shape with stand-in names.

## Release of serde_json

The harness is built with serde_json 1.0.152 in place of 1.0.154. #115 has a panic Location at `read.rs:570:9`; 1.0.154 has the same source text at line 597, 1.0.151 and 1.0.152 at line 570.
This excludes 1.0.154 for these functions. It does not decide between 1.0.151 and 1.0.152.

## Limits

- Names, keys and aliases were read from #115 and written into the source. Their equality is no evidence of its own. The code follows from the field kinds and their order.
- 0x2684070 and 0x38ac6b0, the three `MmFees` windows and the two `VipFees` windows are compiled copies of one function; the packet has one body for each group and does not explain why the node has several.
- The crates and modules of these records in the node are not established here. The owner of each row stays as it was.
- The build ran once, before `build.sh` was written in this form: the same commands in the work folder, and `names.py` gives the same source as the script used then.
- `records.json` includes other names of the harness in symbols; those are its own.

## Reproduce

```sh
P=research/work-items/RE-004-i3913-fees-right-names
python3 $P/census.py --check
CARGO_TARGET_DIR=/tmp/t $P/build.sh /tmp/objects && python3 $P/census.py --objects /tmp/objects   # writes records.json and bodies.bin again
python3 -m unittest tests.test_fees_right_names_115
```

# RE-010 #3912 · Reader field names and diagnostic strings

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison on 16a8f3b31f9. No captured binary was run.

## Which deployment name does the reader report?

At 0x21a3cc0 the PC32 fields +296, +2600 and +3727 all lead to
0x642bb68. Its RELATIVE addend 0x5e78f6 points to the 66-byte diagnostic
`struct variant Hip3DeployAction::SetPerpAnnotation with 5 elements`.
The [deployment probe](../RE-002-node115-deps-wave-deployments/README.md)
emits `PerpDeployAction` there. The two names have the same length. Checking
the descriptor's length or even its complete 16 bytes would miss the error.

[build.sh](build.sh) changes the Rust enum identifier in a scratch copy.
Two fresh builds with rustc 1.95.0, ThinLTO and two codegen units reproduced
the original 7,620-byte unlinked body and relocation fields and the corrected
diagnostic. Both the original and a Serde rename attribute alone gave the
old diagnostic in [controls.log](controls.log). This resolves the spelling
in the diagnostic. It does not establish an external enum tag or other variants.

## Coverage and limits

[strings.py](strings.py) checks 64 PC32 references across 14 complete reader
FDEs. Each must agree with its source body outside the recorded object
relocations. The JSON records list the referring VA, field offset, original
reader VA, packet and unlinked body SHA-256 in that order. Shared addresses
must have identical compiler contents for every listed user.

| Readers | Source operands |
| --- | --- |
| Five OrderAction copies | [orders and struct expectation](../RE-005-action-order-2026bb0/comparison.json) |
| Five CreateVaultAction copies | [initialUsd, maxUsdcFee and struct expectation](../RE-005-i3912-create-vault-content/comparison.json) |
| DelayedAction | [action, is_frontend, expires_after and broadcaster](../RE-005-i3912-json-delayed-action/comparison.json) |
| Two UserGenesis readers and SetPerpAnnotation | [userAndWei, blacklistUsers and variant expectation](deployment.json) |

The [comparison](strings.json) covers 431 string bytes at 22 addresses
and seven 16-byte descriptors. Each descriptor uses a zero-initialized
eight-byte pointer and the compiler string length. The verifier checks
the target RELATIVE relocation and compares the resolved string itself.
All 543 file bytes agree. The seven target-derived addends remain layout
inputs. Truncation and a changed byte are rejected for each object, as are
a missing relocation and an off-by-one addend for each descriptor.

Of 176 unresolved addresses in the [original list](../RE-010-i3912-action-wire-closing-table/data.tsv),
85 were still uncovered before this comparison and 63 remain. Seven extra
objects are pointees outside that list. No code, callee or identity credit.

```sh
p=research/work-items/RE-010-i3912-action-wire-reader-strings
bash "$p/build.sh" work/aw-hip3
python3 -B "$p/strings.py"
python3 -B -m unittest tests.test_i3912_action_wire_reader_strings_115
# Each negative build should report PerpDeployAction and exit 1.
bash "$p/build.sh" work/aw-perp original
bash "$p/build.sh" work/aw-attribute attribute
```

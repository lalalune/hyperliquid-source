# RE-015: node 115 AwsName numeric variant reader 0x14c1cb0 (relocation-qualified rebuild)

- Issue: 3909. Component: constants (the derived Deserialize of global_constants::AwsName, 79 unit variants).
- Target: Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Scope: one complete .eh_frame FDE, `[0x14c1cb0, 0x14c1f2d)`, 637 B. Static analysis only; the node was never executed.

## Result

The function is `__FieldVisitor::visit_u64` of the derive: 0 to 78 select a variant, anything else returns
`invalid value` with the text `variant index 0 <= i < 79`. The unchanged harness of
[RE-015-node115-aws-name-visit-enum](../RE-015-node115-aws-name-visit-enum/README.md) (serde 1.0.230, rmp-serde 1.3.0,
rmp 0.8.14, rustc 1.95.0, ThinLTO) already emits it. The comparison is 610 of 637 bytes raw-equal, and every other
byte is inside one of the 7 relocation fields the linker emitted. No other FDE in the node has the same masked body.

Each masked operand was resolved on both sides and compared ([records.json](records.json), [offline.log](offline.log)):

| Field | Node operand | Comparison |
| ---: | --- | --- |
| 16 | jump table `0x4643d0` | 79 of 79 in-function targets equal, all distinct |
| 521 | `0x63f8ca8` | the string pointer and length of the expected text are equal |
| 533 | `0x63f8c88` | vtable: size, alignment and formatter body equal |
| 555 | GOT `0x64dfed0` | `<Unexpected as Display>::fmt`, masked body equal |
| 577 | `0x15ebb90` | `<&T as Display>::fmt`, body equal |
| 589 | `0x446a6b` | 31-byte format template equal |
| 607 | call `0x14a9620` | **not equal**: 46 instructions against 47 |

The callee at field 607 is `rmp_serde::decode::Error::custom`. The harness copy has one extra instruction,
`mov rax, rbx` before its epilogue, which returns the out pointer; the node copy does not return it. That callee is
a separate, already registered dependency window (`node115-ser-w14-14a9620`). It is not credited here.

## Why the enum is AwsName

Observation: the only caller is the number dispatcher `0x14b7dc0`, reached through the GOT from `0x14b3080`
([RE-010 packet](../RE-010-action-msgpack-number-identifier-115/README.md), copy N1). `0x14b3080` is the callee of both
matched `AwsName` `visit_enum` bodies, `0x14be160` and `0x14be630`. The 79-entry count and the order in which the
compiler laid out the variant arms also agree with the harness enum.

## Credit and limits

One newly registered window, `node115-constants-aws-name-visit-u64-14c1cb0` in `research/byte-windows/fp-constants.json`.
This closes the missing comparison in the first item of issue 3909. The constants denominator and
`research/progress.json` are not changed by this packet, so that item stays open until they account for the function.

## Replay

```sh
python3 research/work-items/RE-015-node115-aws-name-visit-u64/verify.py --check   # no compiler needed
python3 research/work-items/RE-015-node115-aws-name-visit-u64/verify.py --build   # cargo +1.95.0
python3 -m unittest tests.test_constants_aws_name_visit_u64_115
```

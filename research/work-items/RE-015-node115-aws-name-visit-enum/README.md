# RE-015: node #115 AwsName rmp_serde visit_enum 0x14be630 (relocation-qualified rebuild)

- Issue: #3909 (RE-015 constants lane). Component: `constants` (the derived `Deserialize` of `global_constants::AwsName`,
  79 unit variants `Ec..EbHlPerp`, as recorded by RE-015).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Scope: two complete `.eh_frame` FDEs: `[0x14be630, 0x14bf120)` (2,800 B, credited here) and `[0x14be160, 0x14be627)`
  (1,223 B, **already registered** as `node115-fp-serde3r-constants-14be160` by RE-001-node115-serde-w3-residual-visitors;
  rebuilt here only as a cross-check, no new credit). Static analysis only; the node was never executed.

## Result

`harness/` is the RE-015-i3909-cross-cgu-codec-placements harness (MIT; serde 1.0.230, rmp-serde 1.3.0) with one change:
the lock pins **rmp 0.8.14** instead of 0.8.15. Built with rustc 1.95.0, ThinLTO, jemalloc and `-Wl,--emit-relocs`, it
emits both AwsName `visit_enum` monomorphisations, and [verify.py](verify.py) compares them with the node:

| FDE | size | raw-equal | .rela.text fields | twins |
| --- | ---: | ---: | ---: | --- |
| `0x14be630` (VariantAccess form) | 2,800 B | 2,602 | 81 | none |
| `0x14be160` (plain form, already registered) | 1,223 B | 1,215 | 2 | none |

Every byte that differs lies inside a linker-emitted relocation field (`byte_progress.compare` reports
`relocation_qualified`). The relocation masking does not hide different callees or tables, because verify.py checks
every masked operand against the node:

- **Jump tables** (one per function, `.rodata` `0x464084` and `0x463f48`): all 79 entries decode to the same
  in-function targets as the harness table.
- **`unit_variant`** (79 calls from `0x14be630` to `0x14ceae0`): the node callee (127 B) is instruction-equal (49/49) to
  the harness `<rmp_serde::decode::VariantAccess<R,C> as VariantAccess>::unit_variant` (127 B).
- **`any_inner`** (one call from each function to `0x14b3080`, the registered foundation window
  `node115-rmp-anyinner-14b3080`): instruction-equal (454/454) to the harness callee. The callee sizes differ by one byte
  (1,769 vs 1,768 B). That callee is dependency code and is not credited here.
- The harness has two instruction-equal 1,223-byte instantiations (listed in `records.json` `harness_candidates`).
  verify.py takes the one that calls the same `any_inner` as the 2,800-byte function, as the node does.

## Observations, inferences and limits

- Observation: with the 0.8.15 lock (variants.py, [offline.log](offline.log)), both `visit_enum` bodies stay
  instruction-equal, but `unit_variant` drops to 115 B (22/49 instructions) and `any_inner` to 1,776 B (362/454 instructions).
  The node's callees therefore match rmp 0.8.14 `Marker::from_u8` codegen. That rmp 0.8.14 was the node's real dependency
  version is an inference from codegen only.
- Inference: the 2,800-byte body is the form that reaches `visit_enum` through `VariantAccess::unit_variant`, and the
  1,223-byte body is the plain-string form. This follows from the callee sets; the exact rmp_serde call path is not traced.
- No claim about the `any_inner` byte difference, the callers, or the other AwsName codecs (see
  RE-015-i3909-cross-cgu-codec-placements). This packet credits one newly registered window,
  `node115-constants-aws-name-visit-enum-14be630` in `research/byte-windows/fp-constants.json`. That window was the
  constants lane's one first-party bracketed residual extent in RE-001-node115-fde-residual-ledger. The constants
  identity gate stays open.

## Replay

```sh
python3 research/work-items/RE-015-node115-aws-name-visit-enum/verify.py --check     # no compiler needed
python3 research/work-items/RE-015-node115-aws-name-visit-enum/verify.py --build     # cargo +1.95.0, rmp 0.8.14 in the cargo registry
python3 research/work-items/RE-015-node115-aws-name-visit-enum/variants.py           # rmp 0.8.15 negative result
python3 -m unittest tests/test_constants_aws_name_visit_enum_115.py
```

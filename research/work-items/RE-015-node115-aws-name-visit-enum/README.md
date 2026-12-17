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

## RE-001 #3929 scoped replay repair (2026-12-17)

On Linux x86-64 at `ca525dd2bdd1548890075e17cafe9bb93f36adc2`, the exact command
`python3 -B -m unittest discover -s tests -p test_constants_aws_name_visit_enum_115.py -v`
reproduced the reported failure: four tests passed and `test_records_reproduce_from_node`
failed solely because the live registry now annotates `0x14ceae0` with
`node115-alt-decode7-14ceae0` / `foundation`, whereas the historical record says `null`.
The original `records.json`, `ours.json`, `ours.bin`, and `offline.log` were checked
byte-for-byte against their pin `520c442c84a429dae1ef524baf6e4a4191745b95` and remain
unchanged. That pin already contains the newer registration; it is not evidence
that the original live-registry replay was green.

The blocker was mixing historical catalogue annotations with static target evidence.
The verifier now defaults to the annotations pinned by the original records digest
`e3d350ae9ed1b3c71e26f5b65b57365887a093a3e462000a1a19b408b6657795` and accepts an
explicit registry for a separate live audit. The live audit permits exactly the
observed unit-variant registration addition; it still compares every other field
with the complete original record. No target observation or expected count changed.

The new registration is independently checked against the authenticated #115 target:
`[0x14ceae0,0x14ceb5f)` is the 127-byte callee FDE already decoded by this packet.
Its registered source is `RE-008-alt-global-votes/bodies.bin`, offset 0, length 127,
SHA-256 `e5a4988278b44e46a95015ecf7f60f1e889ba3f60c7f062b225d2d4a42fe9160`;
target body SHA-256 is `8f7fc8543c57d9502020909d70287d5d408f6351720cab728b868afddc532035`.
The census relocation is PC32 at offset 118 with addend -4, matching the target's
external operand field. There are 123/127 raw-equal bytes, no unmasked differences,
and equal normalized instruction sequences. This validates the registered comparison,
not complete linkage of that dependency or the integrated node.

After the repair the same unittest command passes all eight tests. Added negative
controls reject corruption at offsets 0 and 118, opcode corruption even with an
updated source hash, missing or shifted relocation fields, and a changed end address.
`python3 -B research/work-items/RE-015-node115-aws-name-visit-enum/verify.py --check`
reproduces the original records exactly: 1,215/1,223 and 2,602/2,800 raw-equal bytes,
2 and 81 relocation fields, original callee and 79-entry table observations intact.
The historical rmp 0.8.15 negative result remains untouched. No compiler rebuild or
captured-code execution was performed; this repair concerns static replay only.

`make doctor` reports static analysis ready and exact rebuild not ready; Ghidra and
optional rustc 1.94.1 are absent, while pinned rustc 1.95.0 is installed. `make verify`
passes authentication, 39 imported files/pins, and 9,888 packet manifests. The absent
indexes were generated with `make index` and `make fde-index` (135,313 FDE records;
no duplicate starts or unwind-table discrepancies). Full-suite, catalogue, and
integration validation remain coordinator responsibilities. No acceptance gate changes.

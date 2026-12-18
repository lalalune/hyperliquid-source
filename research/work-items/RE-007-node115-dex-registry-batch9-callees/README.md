# RE-007 #3920 · Callee correspondence of the batch-9 one-body copies (review finding dex9-4)

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[Identity batch 9](../RE-007-node115-dex-registry-identity-batch-9/README.md) credits 237 windows in 54 symbol
groups from one compiled body per group. Review finding dex9-4: the packet did not check that each copy calls
the corresponding callee. This packet **records** that check for every call site of every copy. It registers,
withdraws and relabels nothing. Under the owner decision of 2026-12-17, copies with different callees keep
their credit; this record is about describing them truthfully.

## Method (`verify.py`, pinned in [callees.json](callees.json))

For each copy and each call/jmp offset, compare the target with the first copy target: `same`; `shape-equal`
(same length, same bytes with rip-relative and rel32 fields zeroed); `label-equal` (registered windows of one
component, same label without addresses); `path-equal` (registered labels end in the same mangled path once
the `17h<hash>E` suffix is removed; legacy mangling drops type arguments, so this shows the same generic
function, not the same instance); `differs`; `site-missing`.

## Observations

| Site kind | Count |
| --- | ---: |
| same | 857 |
| shape-equal | 751 |
| path-equal | 38 |
| label-equal | 28 |
| differs | 48 |
| site-missing | 34 |

- 35 of 54 groups agree at every site (same, shape-equal or label-equal).
- 33 copies are first-party `dex-registry`. 4 have sites that are not same/shape/label-equal; 3 of those
  differ only by `path-equal` targets:
  - `0x30b95a0` (Hip3DeployerFeeState), `0x30dc610` (Hip3Limits), `0x31f61b0` (Hip3DeployerFee) call
    `0x30273d0` where the first copy calls `0x189f500`: both are `drop_in_place<rmp_serde::decode::Error>`
    (56 B, different hashes). At +0x19 one has `mov rdi, [rdi+8]`, the other `add rdi, 8`, before jumping to its own copy
    of `drop_in_place<std::io::Error>` (`0x189e140`, 206 B / `0x3025e80`, 209 B).
  - `0x4956f90` (MainOrHip3) calls rmp `any_inner` `0x49ce8a0` (2,126 B) where the first copy calls `0x1ab1a90` (2,310 B).
- One dex-registry site pair is `differs`: `0x31f61b0` at +605 and +3671 calls `0x2f36ce0` (580 B), the first
  copy `0x17b9710` (537 B). Both are registered as rmp `deserialize_enum`. Their immediate sets are equal apart
  from one stack size (40 vs 56) and both call helpers of the same sizes (1,769 B and 452 B) plus their own
  region copy of `drop_in_place<std::io::Error>` (logged in [offline.log](offline.log)).
- The other `differs` and `site-missing` rows are foundation dependency copies (L1Map drop results, tuple visitors,
  btree `from_iter`). They are listed in `callees.json` and are not first-party registry credit.

## Inference

- The differing registry callees are the same generic functions in another codegen copy (the `0x18`/`0x48`
  and `0x30` address regions call different copies of one helper). This supports the reviewer manual
  conclusion that the credit holds, but it is not a compiled proof of instance identity.

## Limits

- `path-equal` and the `deserialize_enum` comparison are similarity evidence, not proof that the type arguments match.
- Only direct call/jmp targets are compared; indirect calls through the GOT are not.

- `verify.py` fails only when the binary facts change (same, shape-equal, site-missing and each copy component).
  Registry labels change as other sessions relabel windows; a change in label text or in the label-based kinds
  (`label-equal`, `path-equal`, `differs`) is reported, not failed.

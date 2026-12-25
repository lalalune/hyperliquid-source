# RE-007 3916 · MarginTable MessagePack writer 0x274e900 and twin 0x4d71b30, unmatched

Component risk, Linux x86-64 hl-node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Two previously unregistered FDEs, both **unmatched same-extent candidates**. No gate change.

## Question

[RE-007-i3916-risk-table-writer-cfg](../RE-007-i3916-risk-table-writer-cfg/) compared the
lower copy 0x274e900 with the writer built from
[src/node115-risk-margin-table-serde](../../../src/node115-risk-margin-table-serde/) and left it
unregistered. [RE-007-risk-margin-vec-writer](../RE-007-risk-margin-vec-writer/) registered the
copy at 0x38b60e0 as a partial window. This packet registers the remaining two copies the same way.

## Observed

- [verify.py](verify.py) runs the prior packet's target checks for 0x274e900 (pair writer caller
  0x2290d80 at 0x2290e51, GOT and Location bindings, the `collateral_token` key) and its control-flow
  comparison of that copy with two clean builds of the crate (16 CGUs, ThinLTO, opt-level 3,
  overflow checks). Both builds are identical.
- 0x4d71b30 has a complete FDE of the same 1,263 bytes. It equals 0x274e900 at every byte outside
  the 26 operand fields of the rebuilt writer. Its caller is the pair writer 0x53128d0 (call at
  0x53129a1). The decoded destinations of both copies are in [offline.log](offline.log).
- Each copy against the rebuilt body ([writer.bin](writer.bin)): 1,263 bytes, 24 aligned four-byte
  RELA fields masked, 1,074 of 1,167 bytes equal outside them (raw equal 1,076 for 0x274e900 and 1,088
  for 0x4d71b30). [records-274e900.json](records-274e900.json) and
  [records-4d71b30.json](records-4d71b30.json) hold the masks, all 26 bindings and the comparison.
- The difference is block layout only, as the prior packet shows: the node lets the description
  write_str failure fall through into the String deallocation block and places the margin_tiers
  error copy after the return; the rebuild does the reverse. The two deallocation calls therefore
  sit 24 bytes later in the rebuild (+827/+858 against +803/+834) and stay unmasked.

## Inferences and limits

The owner is risk, as for 0x38b60e0: the body serializes the MarginTable fields description,
margin_tiers and collateral_token. Names are inferred. The cause of the layout difference is not
established.

## Reproduce

```sh
p=research/work-items/RE-007-i3916-margin-table-writer-lower
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The first export added `--write`. Register with `python3 "$p/register.py"`.

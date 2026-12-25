# RE-002 · VoteGlobalAction ModifyReferrer JSON decoder (part vendored-crates-p16)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
`uestion: which source gives the 3,585-byte function at 0x3f9f670, which the vendored-p05 JSON harness misses by one
instruction?

## Result

**1 function, 3,585 bytes, is equal to the target outside relocation fields** (3,272 bytes raw-equal): 0x3f9f670, serde_json
1.0.154 `VariantAccess::struct_variant` with the derived visitor of `VoteGlobalAction` variant `"K"` inlined
(v0 harness symbol in [names.tsv](names.tsv)). The variant is
`ModifyReferrer { c: UnvalidatedString, n: Option<Un<u64>>, u: User }`. The
[vendored-p05 harness](../RE-001-node115-vendored-p05-json-access/README.md) declares `c: String`.
[build.sh](build.sh) builds a copy of that harness with this one line changed ([plan.json](plan.json), [patch.py](patch.py)).
The harness itself is not modified. The window is in `research/byte-windows/vendored-crates-p16-modify-referrer.json`
under component action-wire, where the other `VoteGlobalAction` decoders are registered. It had the tag vendored-crates until
2026-12-25 (`tag-moves.tsv` of RE-001-node115-function-owners: derived code of a first-party type has no tag). No gate changes.

## Observed, inferred, unknown

* Observed: built with `c: String`, the closest body is 3,599 bytes. Its only instruction difference is at 0x3f9fa0d:
  the target has `mov rdi, rbp` and the build has `lea rdi, [rsp + 0x150]` (where the deserialized string is placed).
  Built with `c: UnvalidatedString` (a newtype around `String`), the body has the same length and passes the operand
  checks of the shared JSON census ([RE-010 census.py](../RE-010-alt-trading-state-json-decoders/census.py)).
  [offline.log](offline.log) has both outputs.
* Inferred: the field type of `c`. Any newtype around `String` with a derived `Deserialize` would compile to the same
  body. The name `UnvalidatedString` comes from the harness, which uses it for other unvalidated text fields.
* Not checked: LSDA contents. Relocation fields are compared by position and kind and are masked. Their values were not
  produced by a link.

## Reproduce

```sh
p=research/work-items/RE-002-node115-vendored-p16-modify-referrer
DIRS=$(bash $p/build.sh $(mktemp -d))
python3 -B $p/census.py --verify --rebuild $DIRS
python3 -B -m unittest tests/test_vendored_p16_modify_referrer_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

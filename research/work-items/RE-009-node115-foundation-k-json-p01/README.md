# RE-009 · Pretty-JSON Serialize of the unit enum K (0x56183d0)

Target: Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `foundation` (base crate). This packet registers one new window of 394 bytes. It changes no gate.

## Observations (committed output: offline.log, compiled.json)

- `0x56183d0` (394 B) is the out-of-line JSON serializer that the base state writer `0x50ddcc0`
  ([RE-009-node115-foundation-state-writer-inline-values](../RE-009-node115-foundation-state-writer-inline-values/README.md))
  calls at `0x50dde6d`, its only call site. It is a four-way jump table over a one-byte discriminant; each arm writes
  a quote, calls serde_json `format_escaped_str_contents` `0x50a3510` with `lrch`, `vs`, `hb` or `hbm`, and writes
  the closing quote (`do_reserve_and_handle` `0x5963a10` on a full Vec).
- The probe is the sibling packet's probe (derived `K`, variants renamed in discriminant order) plus two more
  `write_value` instances (`String`, and a Display value `D` written with `collect_str`). With them,
  `<K as Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>>` is a 394 B body:
  350 of 350 non-relocation bytes equal, 44 relocation bytes; every relocation is bound to the node's destination
  (jump table case offsets 0x14, 0x99, 0x44, 0x6c; the four strings; the two callees, whose body sizes 552 and 142
  equal the probe's).
- A census of all 394-byte FDEs finds only this body.
- The relocation fields of the comparison come from the compiled object (save-temps), not from the node; the bindings
  are checked against the node afterwards.

## Inferences

- `K` is base crate (foundation) code: the only caller is the foundation state writer reached from
  `base/src/curl.rs:55`.
- The extra `String` and `D` instances are build devices: they give `format_escaped_str_contents` a second
  caller so that it stays out of line as in #115. They are not a claim about the node's source.

## Unknowns

- `0x15a3ac0` (204 B, one caller `0x1505635`, which builds a pretty serializer over a fresh 128-byte Vec) writes
  the same strings in the same order through `format_escaped_str_contents` `0x159cbe0`, but with the opening quote
  hoisted above the jump table and the four calls merged into one. No probe variant tried reproduces it: codegen
  units 1 to 64, K in its own module, an address-taken or wrapped serialize (327 to 339 B), a hand-written
  `serialize_str(match)` (lookup table, inlined), opt-level 1, 2, s and z (396, 406, 71 to 128 B). These trials
  were scratch builds and are not in offline.log. It stays unmatched.

## Reproduce

```
python3 research/work-items/RE-009-node115-foundation-k-json-p01/kjson.py --out $TMPDIR/kjo
python3 tools/run_tests.py --only tests/test_foundation_k_json_p01_115.py
```

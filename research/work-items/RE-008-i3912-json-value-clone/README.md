# serde_json `Value::clone` code: Vec<Value>, Bucket<String, Value> and the bucket `clone_into` (#3912)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static
analysis only; the captured node was never executed, and the harness binary is built and read, never run.

## Result

Three #115 functions are equal to functions of a linked rustc 1.95.0 cargo harness (ThinLTO, 3 codegen units) outside
their relocation fields, and every relocation field refers to the same thing on both sides (`offline.log`):

| #115 | Bytes | Function | Dependency |
|---|---|---|---|
| `0x5b51ac0..0x5b51edb` | 1,051 | `<[indexmap::Bucket<String, serde_json::Value>] as SpecCloneIntoVec>::clone_into` | rust-alloc |
| `0x5b491c0..0x5b49486` | 710 | `<Vec<serde_json::Value> as Clone>::clone` (Value::clone inlined, recursive) | rust-alloc |
| `0x5b4a330..0x5b4a513` | 483 | `<indexmap::Bucket<String, serde_json::Value> as Clone>::clone` | vendored-crates (indexmap) |

2,244 B in all, registered in `research/byte-windows/dep-json-value-clone.json` as dependency code (component
`foundation`), not as first-party action-wire credit. None of the three was registered before; the owner table lists
`0x5b51ac0` and `0x5b4a330` as `lead crate:hashbrown` (one dependency caller each) and `0x5b491c0` as unknown.

## Harness

`harness/app` clones a `serde_json::Value` (feature `preserve_order`) behind `#[inline(never)]`. Crates come from the
repository vendors: serde_json 1.0.152 (one of the two releases the z_vendor panic locations fit, RE-002 versions.tsv),
indexmap 2.7.1 and hashbrown 0.15.2, tikv-jemallocator 0.6.0. `build.rs` links with `--emit-relocs` so the binder can
read every relocation. `verify.py` is the binder of
[RE-008-node115-serde-json-newtype-variant](../RE-008-node115-serde-json-newtype-variant/README.md) with this harness,
`targets.json` and one added report (`--near`).

Observations from scratch builds of the same source before it was moved here (not committed as evidence): at 1, 2, 4, 6,
8, 12 and 16 codegen units at most `Vec<Value>::clone` matched; only 3 units gave all three. The committed result is only
the 3-unit build in `offline.log`.

## Callees

`verify.py` binds each call, data and jump-table operand: callees whose harness body is itself equal (recursively),
imports, jump tables, or an entry of `identified_callees` in `targets.json`. The identified entries are registered
windows built in other harnesses (jemalloc entry points, `drop_in_place::<Value>` 0x5b1ca90,
`drop_in_place::<Bucket<String, Value>>` 0x5b28480) and one that is **not** registered:

- `0x4ed0440`, `<IndexMap<String, Value, RandomState> as Clone>::clone`, 441 B in both. The harness body is equal except
  for the result test after the first `finish_grow` call (`--near` output in `offline.log`): harness
  `cmp dword [rsp+0x38],1 / jne`, #115 `cmp byte [rsp+0x38],0 / je`. #115 uses both forms in one function
  (`0x4ed0440` has the byte form at +0x113 and the dword form at +0x15e; `0x4ed0230` the reverse order), so it is a
  per-site LLVM lowering choice that this harness does not reproduce. The same 441 B shape repeats at about 20 other
  addresses in `0x4ed0600..0x4ed3810` (other K, V). It stays a lead; it is not counted.

## Replay

```sh
cd research/work-items/RE-008-i3912-json-value-clone
python3 -B verify.py --two-builds --write --near 0x4ed0440   # rebuilds twice, rewrites records.json and bodies.bin
python3 -m unittest tests.test_json_value_clone_115           # from the repository root
```

Without `--write`, `verify.py` asserts that the rebuilt records equal the committed ones. No gate changes.

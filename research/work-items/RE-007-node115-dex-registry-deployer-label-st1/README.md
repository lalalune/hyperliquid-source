# RE-007: node 115 dex registry, set deployer label (single-layout copy, 0x2c55890)

- Component: `dex-registry` (issue 3920). Found and done by orderbook-p02 (issue 3915): the FDE was on the orderbook
  part lists by address proximity only; its strings and callees belong to l1/dex_registry.
- Target: Linux x86-64 `hl-node` 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim: byte comparison for one complete FDE, newly registered (it was uncompared on main). Names and types are
  inferred. No gate change.

## Result

| FDE | Bytes | Rebuild | Raw-equal / relocation fields |
| --- | ---: | --- | --- |
| 0x2c55890..0x2c55a1b | 395 | `St::set_label` (flag +0x42ac, clearinghouses +0x7c0), `harness/src/main.rs` | 359 / 9 fields |

All bytes outside the 9 relocation fields are equal (`offline.log`: `verify.py --rebuild --self-test`). Relocation
fields are left as the compiler emitted them; no operand is filled in from the target. Both string literals
(`duplicate deployer label`, 24 B, and `deployer label already set`, 26 B) are compared with the target bytes the
target displacement points to. One callee (`RawTable::find`, 0x26fe810) is shown equal to a compiled body; the other
callees are compared by destination only (listed in `offline.log`).

## Observations (target disassembly)

- Same method as RE-007-node115-dex-registry-deployer-label (0x55c8c60 and 0x55c8e20, 439 B), in the crate copy whose
  state has only the layout with the flag at +0x42ac and the clearinghouses at +0x7c0.
- Here `VacantEntry::insert` stays out of line (call 0x26f7950, 993 B) and `IndexMap::hash` is 0x2b6e540; in the
  439 B copies `RefMut::insert_unique` is called directly and the entry bounds check is inlined.
- Result tags: 0x108 when the byte at +0x42ac is set; 0xee with a static message for the two errors; 0x1a2 = Ok.

## Inferences

- Rebuilt with codegen-units = 4 and ThinLTO (`harness/Cargo.toml`). With 8, 16 or 32 units the same source gives the
  439 B form (`VacantEntry::insert` inlined), with 1 or 2 units a larger inlined body (`offline.log`, negatives.py).
  So the unit split, not the source, separates this copy from the 439 B copies. That is a build device; it does not
  say how the node partitioned its crates.
- `support::label_taken` is a stand-in for the GOT callee 0x446a8e0 (signature only). `get` in main.rs is a second
  user of the map that keeps hash and find out of line (the target has IndexMap::get 0x2b6e470 sharing find).

## Unknowns

- The real names of the state type, the label check and the error enum.
- Why the node has two crate copies of this method with different inlining.

## Reproduce

```
python3 research/work-items/RE-007-node115-dex-registry-deployer-label-st1/verify.py --rebuild --self-test
python3 research/work-items/RE-007-node115-dex-registry-deployer-label-st1/negatives.py 1 2 8 16 32
python3 research/work-items/RE-007-node115-dex-registry-deployer-label-st1/register.py
```
Needs rustc 1.95.0 (`cargo +1.95.0`) and the vendored crates the harness patches in; no network.

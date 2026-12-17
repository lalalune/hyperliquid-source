# RE-010 · `#3912` Wave 5: Direct Action Payload & Container Serializers (`rmp 0.8.14`)

Issue `#3912`, component `action-wire`. Target: Linux x86-64 `artifacts/node/115/hl-node` #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only;
the captured node binary was never executed.

## Result

- **Registered Rule-H-strict windows:** **261 FDEs / 125,580 B** (`0` non-relocation byte diffs, `0` extent mismatches, `0` `crates.io` registry entries in `harness/Cargo.lock`).
  - First-party `action-wire`: **69 FDEs / 52,365 B**
  - Attributed library/sysroot (`vendored-crates` / `rust-alloc` / `rust-core` / `rust-std`, neutral `foundation` component): **192 FDEs / 73,215 B**
- **Strict Rule H:** Verified via `RE-010-alt-action-deserializers/rebuild.py::other_callees()` + exact `0`-mismatch compiled PLT32 callee FDE size binding for distinct writer/reader monomorphizations. Failing copies stay honestly withheld in `records.json["rule_h_withheld"]`.
- **Negative controls (`5/5` rejected):** flipped non-relocation byte, shortened FDE, corrupted literal referent, corrupted compiled callee-size signature, zero `crates.io` registry entries check.

## Replay

```sh
python3 research/work-items/RE-010-i3912-direct-action-serializers/rebuild.py --self-test
python3 -m unittest tests.test_action_wire_i3912_direct_serializers_115
```

**Ownership correction (#3906):** the windows compiled from `L1Map<K, V>`'s own serde code are now registered under
`foundation`, because `L1Map` is a `base` type. Counts above that call them action-wire predate this. The byte
comparisons did not change.

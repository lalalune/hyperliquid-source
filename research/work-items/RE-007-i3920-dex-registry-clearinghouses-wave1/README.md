# RE-007 #3920 · `dex-registry` `clearinghouses.rs` Business Logic (Wave 1)

- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component / Issue:** `dex-registry` (`#3920`)
- **Source:** [ext.rs](ext.rs) + [main.rs](main.rs) (`#![forbid(unsafe_code)]`, zero external dependencies)
- **Compiler:** `rustc +1.95.0 --edition=2021 -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C codegen-units=1` (verified bit-for-bit deterministic across two independent builds)

## Summary

Clean-room reconstruction of **2 previously uncompared first-party `dex-registry` FDEs (`784 B`)** in `l1/src/dex_registry/clearinghouses.rs`:

| Window ID | VA Range | Size | Relocs | Non-reloc equal | Diffs |
| --- | --- | ---: | ---: | ---: | ---: |
| `node115-i3920-dexreg-register-cgu3-557d9f0` | `0x557d9f0..0x557dbb7` | 455 B | 10 | 415 / 415 B | 0 |
| `node115-i3920-dexreg-is-active-434fae0` | `0x434fae0..0x434fc29` | 329 B | 9 | 293 / 293 B | 0 |
| **Total** | **2 FDEs** | **784 B** | **19** | **708 / 708 B** | **0** |

## Evidence & Controls

- **Observations:** Both FDEs match exact `.eh_frame` bounds and have 0 overlaps with existing registered windows. All `708 / 708` non-relocation bytes match Node `#115` with `0` diffs; every GOT/call relocation target falls inside `.got` / `.text` / `.plt`.
- **Behavioral & negative controls:** Built-in `rustc --test` suite tests the exact `100` vs `101` name-length boundary (`NameTooLong`), `0x510`-byte `Ch` struct size, and the 6-case `opt_a`/`opt_b` active predicate matrix. `verify.py` verifies `8/8` negative controls (`end + 1` shift, entry opcode flip, interior byte flip, GOT target bounds corruption).
- **Inferences & unknowns:** Original Rust symbol names, cross-crate callee bodies behind the GOT/call boundaries, final link placement, and whole-ELF equivalence remain outside this packet. No full-scope `identity` gate is claimed.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-007-i3920-dex-registry-clearinghouses-wave1/verify.py --check --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest -v tests/test_dex_registry_i3920_clearinghouses_wave1_115.py
```

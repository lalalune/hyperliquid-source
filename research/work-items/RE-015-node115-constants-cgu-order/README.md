# RE-015 · Node #115 `global_constants` CGU function order (partial)

- **Component / Issue**: `constants` (`global_constants/*`), Refs #3909 (identity gate, text layout part)
- **Target**: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: as [RE-015-node115-constants-cgu-data-identity](../RE-015-node115-constants-cgu-data-identity/README.md) (`rustc 1.95.0`, `opt-level=3`, `lto="thin"`, serde_json path remap), plus `strum 0.26.2` / `strum_macros 0.26.2` (derive).
- **Method**: static ELF comparison only; the captured node binary is never executed. Every number below is printed in [offline.log](offline.log).

## Result (partial)

The earlier packets match the bytes of all 40 CGU functions but not their **placement**: the committed data-identity harness lays the 40 functions out with 59 pairwise order inversions against node #115. This packet localizes the layout rule and reproduces the node order for **36 of the 40** functions. The remaining 4 are shared generic instances that this harness still emits in another codegen unit.

| Build | CGU FDEs paired (reloc-qualified) | data mismatches (of 3,984 B) | segments sorted | inversions, all paired | inversions, non-shared |
|---|---:|---:|---:|---:|---:|
| control A: committed data-identity harness | 40/40 | 0 | 1/3 | 59 | 9 |
| **[harness/](harness/)** (`verify.py --rebuild`) | **40/40** | **0** | **3/3** | 50 | **0** (36/36 in node order) |


## Layout model

Observed: listed in node address order, the 40 CGU functions fall into three contiguous segments: `0x1772f80..0x1775dd0` (13 FDEs, `aws_name` items), `0x1775dd0..0x1777fb0` (14 FDEs, serde_json generic instances) and `0x1777fb0..0x1778ad7` (13 FDEs, `static_config` items). Inside each segment the functions are in ascending order of their **legacy-mangled symbol names** (the `17h<hash>` suffix is masked because hashes are not comparable across builds). verify.py checks this for every segment by placing the harness symbol of each paired function at its node address.

Inferred: each segment is one rustc codegen unit (rustc emits a CGU's items sorted by symbol name, and the linker keeps object order). The harness build obeys the same rule: its own emission order of these functions equals the sorted symbol order.

## What the order constrains (and what changed in the harness)

1. **`AwsName` `Display`/`FromStr` come from `strum` derives** (observed constraint, inferred crate). The node puts a 0x20-byte `Debug::fmt` that writes `VariantNotFound` (`0x1774e40`) between `drop_in_place<serde_json::Error>` and `<AwsName as Display>::fmt`. With a local `VariantNotFound` type its symbol (`_ZN80_...`) sorts after `_ZN74_...AwsName...Display`. With `strum::ParseError` it is `_ZN54_$LT$strum..ParseError...` and sorts before it, as in the node. The node also holds strum's `ParseError` Display text `Matching variant not found` (one occurrence). `derive(strum::Display, strum::EnumString)` replaces both hand-written impls and their `#[inline(never)]` markers, and all 40 bodies still pair.
2. **strum_macros is at most 0.26.2** (observed in controls B and C). 0.27.x marks `from_str` `#[inline]`, so the node's out-of-line `FromStr` (`0x1775500`, called through GOT `0x64e2400`) is inlined away. 0.26.3 renders unit variants with `format!`, so `Display::fmt` grows far beyond the node's 0x6a0 B. 0.26.2 renders `Display::fmt("Ec", f)` (that is, `f.pad`) and a non-inline `from_str`.
3. **The `STATIC_CONFIG` initializer is a closure** (observed constraint). The function at `0x17785f0` (target of the `STATIC_CONFIG` init-fn pointer) sorts between `_ZN46_...Expected...fmt` and `_ZN4core3ptr42...`. A named `fn new_static_config` cannot sort there. A non-capturing closure coerced to `fn() -> StaticConfig` is emitted as `core::ops::function::FnOnce::call_once` (`_ZN4core3ops8function6FnOnce9call_once`), which does. The harness now uses `LazyLock::new(|| { ... })` with source lines and columns kept, so all 22 Locations stay identical.
4. **The config-file reader is not named `read_aws_name`** (observed constraint, name unknown). `0x17783e0` sorts after `..static_config8home_dir17h..` and before `_ZN44_...`, but `..static_config13read_aws_name` sorts before `8cham_dir`. Any 9-letter identifier in `static_config` (or an 8-letter one above `home_dir`) fits. The harness uses `read_conf` as a **placeholder**. The node binary is stripped, so the real name is not recoverable from this evidence.

## Not covered (identity gate stays open)

- **4 shared instances unplaced**: the `Once::call_once_force` closure `0x1774bf0`, its `FnOnce` vtable shim `0x1774c80` and the `Expected::fmt` thunks `0x1774c60`/`0x17785b0`. In the node they sit inside the `aws_name` and `static_config` segments at their sorted positions. The Once vtable `0x6411220` that references them is used from about 180 LEA sites across many crates and from none inside the CGU. In the harness these instances land in the `app` crate's codegen unit. `-Zshare-generics=y` is ruled out (control D). The mechanism that places them in `global_constants` is **unknown**.
- Absolute addresses: only relative order is checked. Inter-function padding and the CGU's position in the whole `.text` are not.
- The unwind and reference-census packets were not re-run against this harness. Only the code and data-block checks shown here were re-run (40/40, 0 mismatches).

## Negative results

| Build | CGU FDEs paired (reloc-qualified) | data mismatches (of 3,984 B) | segments sorted | inversions, all paired | inversions, non-shared |
|---|---:|---:|---:|---:|---:|
| control B: strum + strum_macros 0.27.2 (`from_str` inlined) | 38/40 | 200 | 3/3 | 45 | 0 |
| control C: strum_macros 0.26.3 (`format!` Display) | 39/40 | 79 | 3/3 | 49 | 0 |
| control D: `-Zshare-generics=y`, legacy mangling forced | 19/40 | 2,507 | 2/3 | 28 | 25 |

B and C keep the order rule but lose body identity; D changes code generation broadly, so the node was not built with shared generics.

Earlier run (not re-logged here): moving `cham_dir`/`home_dir`/`read_aws_name`/`new_static_config` around in `static_config.rs` changed no address, which rules out source order as the sort key.

## Reproduce

```
python3 research/work-items/RE-015-node115-constants-cgu-order/verify.py
python3 research/work-items/RE-015-node115-constants-cgu-order/verify.py --rebuild
python3 -m pytest -q tests/test_constants_cgu_order_115.py
```

The first command is offline (node binary plus committed records.json). The second fetches the pinned crates and rebuilds harness/. Controls B to D need the variant trees described in offline.log.

# RE-015 · Node #115 `global_constants` CGU function order

- **Component / Issue**: `constants` (`global_constants/*`), Refs #3909 (identity gate, text layout part)
- **Target**: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: as [RE-015-node115-constants-cgu-data-identity](../RE-015-node115-constants-cgu-data-identity/README.md) (`rustc 1.95.0`, `opt-level=3`, `lto="thin"`, serde_json path remap), plus `strum 0.26.2` / `strum_macros 0.26.2` (derive).
- **Method**: static ELF comparison only; the captured node binary is never executed. Every number below is printed in [offline.log](offline.log).

## Result

The earlier packets match the bytes of all 40 CGU functions but not their **placement**. The committed data-identity harness lays the 40 functions out in an order that only 31 of 40 node positions accept. This packet localizes the layout rule and changes the harness source so that one build **reproduces the node #115 function order of the CGU**. The 40 harness FDEs between the images of the first and last node CGU FDE (`0x45a70..0x4b330`) are exactly 40, and each compares relocation-equal to the node FDE at the same position. All 85 references between functions of the CGU resolve to the positional counterpart. The offset of each function from the region start is the same as in the node (40/40), and the 39 padding gaps (333 B of `int3` fill) are byte-equal. The whole span `0x1772f80..0x1778ad7` (23,383 B = 23,050 B of functions + 333 B of padding) is therefore laid out identically relative to its start. Code (40/40) and data-block identity (3,984/3,984 B, 0 mismatches) are kept.

| Build | CGU FDEs paired (reloc-qualified) | data mismatches (of 3,984 B) | positional equal | intra-CGU refs consistent | segments sorted | inversions, all / 36 non-shared |
|---|---:|---:|---:|---:|---:|---:|
| control A: committed data-identity harness | 40/40 | 0 | 31/40 | 69/72 | 1/3 | 59 / 9 |
| **[harness/](harness/)** (`verify.py --rebuild`) | **40/40** | **0** | **40/40** | **85/85** | **3/3** | 50 / **0** |


Two metrics are reported. **Positional** compares the harness region and the node CGU function for function, in address order; this is the identity result. **Segments sorted** and **inversions** use the content pairing of the earlier packets. That pairing resolves each node FDE to the first relocation-equal harness FDE. For 4 identical-body generic instances (`Once::call_once_force` closure `0x1774bf0`, its `FnOnce` vtable shim `0x1774c80`, `Expected::fmt` thunks `0x1774c60`/`0x17785b0`) it picks the `app` crate's twin copy, not the `global_constants` copy at the node position. That is why inversions over all 40 stay at 50 while the 36 other functions show 0. The positional check does not depend on that choice.

## Layout model

Observed: listed in node address order, the 40 CGU functions fall into three contiguous segments: `0x1772f80..0x1775dd0` (13 FDEs, `aws_name` items), `0x1775dd0..0x1777fb0` (14 FDEs, serde_json generic instances) and `0x1777fb0..0x1778ad7` (13 FDEs, `static_config` items). Inside each segment the functions are in ascending order of their **legacy-mangled symbol names** (the `17h<hash>` suffix is masked because hashes are not comparable across builds). verify.py checks this for every segment by placing the harness symbol of each paired function at its node address.

Inferred: each segment is one rustc codegen unit (rustc emits a CGU's items sorted by symbol name, and the linker keeps object order). The harness build obeys the same rule: its own emission order of these functions equals the sorted symbol order.

## What the order constrains (and what changed in the harness)

1. **`AwsName` `Display`/`FromStr` come from `strum` derives** (observed constraint, inferred crate). The node puts a 0x20-byte `Debug::fmt` that writes `VariantNotFound` (`0x1774e40`) between `drop_in_place<serde_json::Error>` and `<AwsName as Display>::fmt`. With a local `VariantNotFound` type its symbol (`_ZN80_...`) sorts after `_ZN74_...AwsName...Display`. With `strum::ParseError` it is `_ZN54_$LT$strum..ParseError...` and sorts before it, as in the node. The node also holds strum's `ParseError` Display text `Matching variant not found` (one occurrence). `derive(strum::Display, strum::EnumString)` replaces both hand-written impls and their `#[inline(never)]` markers, and all 40 bodies still pair.
2. **strum_macros is neither 0.26.3 nor 0.27.x** (excluded by controls C and B). 0.26.4 fits as well as 0.26.2 (control E), so "0.26.2 or older", stated here before, was too strict (0.26.0 to 0.26.2 generate the same unit-variant code and are not distinguished either). 0.27.x marks `from_str` `#[inline]`, so the node's out-of-line `FromStr` (`0x1775500`, called through GOT `0x64e2400`) is inlined away. 0.26.3 renders unit variants with `format!`, so `Display::fmt` grows far beyond the node's 0x6a0 B. 0.26.2 renders `Display::fmt("Ec", f)` (that is, `f.pad`) and a non-inline `from_str`.
3. **The `STATIC_CONFIG` initializer is a closure** (observed constraint). The function at `0x17785f0` (target of the `STATIC_CONFIG` init-fn pointer) sorts between `_ZN46_...Expected...fmt` and `_ZN4core3ptr42...`. A named `fn new_static_config` cannot sort there. A non-capturing closure coerced to `fn() -> StaticConfig` is emitted as `core::ops::function::FnOnce::call_once` (`_ZN4core3ops8function6FnOnce9call_once`), which does. The harness now uses `LazyLock::new(|| { ... })` with source lines and columns kept, so all 22 Locations stay identical.
4. **The config-file reader is not named `read_aws_name`** (observed constraint, name unknown). `0x17783e0` sorts after `..static_config8home_dir17h..` and before `_ZN44_...`, but `..static_config13read_aws_name` sorts before `8cham_dir`. Any 9-letter identifier in `static_config` (or an 8-letter one above `home_dir`) fits. The harness uses `read_conf` as a **placeholder**. The node binary is stripped, so the real name is not recoverable from this evidence.

## Registry attribution

The harness symbols also name the owner of each body. Ten registered windows in this CGU are upstream generic instances, so they carry a `dependency` tag and are not counted as first-party `constants` bytes: `0x1772f80`, `0x1777fb0` (`rust-alloc`, `String` Display); `0x1774bf0`, `0x1774c80` (`rust-std`, `Once::call_once_force` closure and its vtable shim); `0x1778590`, `0x1778840` (`rust-core`, `&T` Display and `str::trim_matches`); `0x1774c60`, `0x17785b0`, `0x17785d0` (`serde_core` `Expected::fmt`) and `0x1774e40` (`strum::ParseError` Debug), both `vendored-crates`. `0x17785f0` stays first-party: its symbol is `FnOnce::call_once`, but its body is the `STATIC_CONFIG` closure. `tests/test_constants_cgu_attribution_115.py` checks this against records.json.

## Not covered (identity gate stays open)

- Absolute placement. Relative layout and padding inside the span are checked; the CGU's position in the whole `.text` and its neighbours are not.
- The real identifier of `0x17783e0` (see 4). The crate that provides the derives is inferred from symbol order plus the `Matching variant not found` string, not from a crate path.
- Consumer side (inference only): in the harness the `global_constants` Once closure/shim carry `.llvm.<n>` promoted names, so another module references them after ThinLTO import. In the node the Once vtable `0x6411220` is used from about 180 LEA sites across crates. That fits consumers that inline a `global_constants` accessor through ThinLTO import rather than instantiate `LazyLock::force` themselves. Not verified.
- Sibling packets: `verify.py --siblings` re-derives the [unwind](../RE-015-node115-constants-cgu-unwind-identity/README.md) and [reference-census](../RE-015-node115-constants-cgu-reference-census/README.md) summaries on this build. Every summary key equals the committed value (offline.log). Those packets still pin the data-identity harness as their own source.

## Negative results

| Build | CGU FDEs paired (reloc-qualified) | data mismatches (of 3,984 B) | positional equal | intra-CGU refs consistent | segments sorted | inversions, all / 36 non-shared |
|---|---:|---:|---:|---:|---:|---:|
| control B: strum + strum_macros 0.27.2 (`from_str` inlined) | 38/40 | 200 | 12/40 | 3/9 | 3/3 | 45 / 0 |
| control C: strum_macros 0.26.3 (`format!` Display) | 39/40 | 79 | 37/40 | 85/85 | 3/3 | 49 / 0 |
| control D: `-Zshare-generics=y`, legacy mangling forced | 19/40 | 2,507 | 1/40 (160 FDEs in region) | 0/0 | 2/3 | 28 / 25 |
| control E: strum 0.26.3 + strum_macros 0.26.4 (**also matches**) | 40/40 | 0 | 40/40 | 85/85 | 3/3 | 50 / 0 |

B and C keep the symbol-order rule but lose body identity. D changes code generation broadly, so the node was not built with shared generics.

Earlier run (not re-logged here): moving `cham_dir`/`home_dir`/`read_aws_name`/`new_static_config` around in `static_config.rs` changed no address, which rules out source order as the sort key.

## Reproduce

```
python3 research/work-items/RE-015-node115-constants-cgu-order/verify.py
python3 research/work-items/RE-015-node115-constants-cgu-order/verify.py --rebuild
python3 research/work-items/RE-015-node115-constants-cgu-order/verify.py --siblings work/re015-cgu-order/target/release/app
python3 -m pytest -q tests/test_constants_cgu_order_115.py
```

The first command is offline (node binary plus committed records.json). The second fetches the pinned crates and rebuilds harness/. Controls B to D need the variant trees described in offline.log.

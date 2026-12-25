# Texts by asset name read as numbers by asset number (three copies)

- Component: exchange (`0x2c69d40`, `0x55f6790`, `0x55f5e90`); dependencies: none. Part of #3912.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run. ELF virtual addresses, exclusive ends.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- No gate is requested.

**Result.** 3 complete functions of the node (6,900 bytes, 6,520 equal without masking) equal functions that unmodified rustc 1.95.0 emits for the independent source in `harness`. All bytes outside the relocation fields are equal.

| Node function | Component | Bytes | Equal without masking | Fields | Compiled function |
| --- | --- | ---: | ---: | ---: | --- |
| `0x2c69d40` | exchange | 2300 | 2160 | 36 | `app::values::asset_values::<()>` |
| `0x55f6790` | exchange | 2300 | 2180 | 36 | `app::values::asset_values::<()>` |
| `0x55f5e90` | exchange | 2300 | 2180 | 36 | `app::values::asset_values::<[u8; 2928: usize]>` |

Builds: `main` is `harness/Cargo.toml`, package `app`, 16 units, opt-level 3, thin LTO, overflow checks, no further flags.

`0x2c69d40`, `0x55f6790` and `0x55f5e90` are the same function for three executors of vote-global actions. Arguments: the exchange state and, by value, a map from text to text.

1. More than 10,000 entries give error 0x158, and the map is released.
2. For every entry in key order: a name of more than 100 bytes gives error 0x158; the first dex of the exchange is taken (an empty dex list panics at `l1/src/dex_registry/clearinghouses.rs:11:29`); `0x421a8b0` finds the asset number of the name in the metadata of that dex.
3. A value text of more than 100 bytes gives error 0x158. The decimal parser `0x43099f0` reads the text, and the result is converted to f64; no f64 gives error 0xaf.
4. The result is a map from asset number to f64. The first error ends the loop and releases what is left.

The dex list stands at `+0x7c0` in the first two copies and at `+0x1330` in the third, whose exchange type has one larger field.

Owner. No rule of [RE-001-node115-ownership-rules](../RE-001-node115-ownership-rules/rules.md) decides: the only own line is that of the first dex, which appears in 267 functions of 6 components. The functions are registered under the lead given there for `0x2c69d40`, exchange (place between lines of `l1/src/exchange/`).

What decided the match:

- The name check is evaluated before the first dex is taken, and the asset number and the number are both evaluated inside the call of `insert`. With the asset number bound to a variable first, the body is 2,280 bytes and has a smaller frame.
- The lookup of the asset is a separate function that takes the checked name; written with the check inside, the frame is again smaller or six instructions differ.
- The lookup stands in another module than its caller, so that it is compiled in another codegen unit. In one module, 29 of 465 instructions differ.
- The crate with `decimal` holds a second function of the same meaning (`decimal2`). LLVM merges the two; with only one of them the test after the conversion and the error path differ (96 of 465 instructions).
- The functions `short_ref`, `at_most` and `decimal` are inlined by LLVM, not by rustc.

Build devices, not claims about the node: an unused empty `String` in those functions, which keeps rustc from inlining them early; the crate `clearing`, so that the error of the empty dex list has its own release function; further users of the map iterator (`walk`, `first`); the anchors that reach the functions through pointers; stand-in bodies for the asset lookup, the decimal parser, the conversion and the insertion. Names of types, crates and errors are inferred or invented; the error numbers are observed. The final crate uses edition 2024.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program with its CIE, and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Referenced symbols: 11 different body; 10 equal body; 1 not compiled by this harness; 1 static or table. "Equal body" means that the harness compiles the callee too and that it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<base::L1Map<usize, f64>>::insert` | `0x2dc13a0` | foundation: foundation insert (0x2dc13a0) | different body: 351 bytes built, 1090 in the node |
| `<base::L1Map<usize, f64>>::insert` | `0x4dcf640` | foundation: foundation insert (0x4dcf640) | different body: 351 bytes built, 1090 in the node |
| `<alloc::collections::btree::map::IntoIter<ext::Unvalidated<alloc::string::String>, ext::Unvalidated<alloc::str` | `0x2440700` | foundation: rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next | same length, 770 fixed bytes differ |
| `<alloc::collections::btree::map::IntoIter<ext::Unvalidated<alloc::string::String>, ext::Unvalidated<alloc::str` | `0x51e0320` | foundation: rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next | same length, 770 fixed bytes differ |
| `<alloc::collections::btree::map::IntoIter<usize, f64>>::dying_next` | `0x24465c0` | foundation: rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next | same length, 766 fixed bytes differ |
| `<alloc::collections::btree::map::IntoIter<usize, f64>>::dying_next` | `0x51db960` | foundation: rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next | same length, 766 fixed bytes differ |
| `_Unwind_Resume` | `0x63f0a50` | nothing | static or table |
| `dec::parse_decimal::h090cf9d6b4544da9` | `0x43099f0` | l1-shared: exact decimal text with f64 fallback | different body: 389 bytes built, 502 in the node |
| `dec::Decimal::to_f64::h98351293937d43e9` | `0x5c44b40` | foundation: rust_decimal 1.36.0 (overflow-checks): _ZN80_$LT$rust_decimal..decimal..Decimal$u20$as$u | different body: 160 bytes built, 669 in the node |
| `ext::asset_by_name::h3e70db88bba05c33` | `0x421a8b0` | assets: perp_meta::asset_by_name (RE-004 i3908-b2 reconstruction; lead l1/src/asset/pdi.rs) | different body: 339 bytes built, 284 in the node |
| `core::ptr::drop_in_place<wire::Error>::hef7d9a5b1777bfe7` | `0x44e0810` | action-wire: Action wire error_drop error drop copy (c44e0810 copy) at 0x44e0810 | different body: 353 bytes built, 842 in the node |
| `core::ptr::drop_in_place<wire::Error>::hfc8003a130b543bc` | `0x42320d0` | foundation: core::ptr::drop_in_place of the shared Error with address-taking I/O drop, called by Vau | different body: 353 bytes built, 842 in the node |
| `_rjem_sdallocx` | `0x635de30` | foundation: tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rjem_sdallo | not compiled by this harness |

Panic locations that the harness names: `clearing/src/lib.rs:10:61`. Those in first-party files are open: the harness has its own file and line there, and the node's are read from the node.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes. Field meanings rest on the callers and on the serializers named above, not on names in the node.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root with rustc 1.95.0 and its x86_64-unknown-linux-gnu standard library:

```sh
python3 -B research/work-items/RE-010-node115-vote-dex-asset-values/verify.py --rebuild --check
```

`verify.py --check` alone replays the stored bodies, runs the corruption controls and compares the registry rows. [offline.log](offline.log) is the output of the command above. `keep_objects.sh` stands for the linker: nothing is linked.

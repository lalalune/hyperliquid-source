# Two special prices of the exchange state set from action text: all three copies

- Component: dex-registry; dependencies: none. Issues: #3920.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `9ca63c36f2`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (2,802 bytes, 2,562 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2767d10` | 934 | main-u1 | `<node115_special_price_update::state::State<2, 962>>::set_special_price` |
| `0x53811a0` | 934 | main-u1 | `<node115_special_price_update::state::State<368, 962>>::set_special_price` |
| `0x5381550` | 934 | main-u1 | `<node115_special_price_update::state::State<2, 962>>::set_special_price` |

Builds: `main-u1` is `harness/Cargo.toml`, 1 units.

**What the function does.** `fn(out, state: &mut State, native: bool, text: Option<&String>) -> Result<(), L1Error>`. 0x2767d10 and 0x5381550 work on
the exchange state with the clearinghouse `Vec` at +0x7c0, 0x53811a0 on the one with the `Vec` at +0x1330. Each has one caller that calls it
twice (0x2830710, 0x5434da0, 0x54358a0; the latter two run action 25, `set_global`): first with flag 1 and the optional text at +0x50 of the
action, then with flag 0 and the text at +0x38.

1. No text (null pointer): success, nothing changes.
2. More than 100 bytes: error 0x158.
3. The text is parsed as an exact decimal (0x43099f0, its error is passed on) and converted with rust_decimal's `to_f64` (0x5c44b40). No value:
   error 0xaf. That error is built before the test, so it is also dropped on success (0x42320d0).
4. NaN, infinite, zero and negative prices: error 0x7b.
5. Clearinghouse 0 must exist, otherwise `unwrap` panics with error 0x156 at `l1/src/dex_registry/clearinghouses.rs:17:33`.
6. 0x366f900 (RE-007-risk-duration-115) decides with the reference oracle of clearinghouse 0 (+0x160), the block time (state +0x60), the chain
   byte (+0xb9a or +0x170a), the flag, the new and the old price and the clearinghouse itself. If it returns true, the price stays as it was
   and the function still reports success. Otherwise the new price is stored at +0x7a8 (flag 1) or +0x7a0 (flag 0).

This agrees with the caller part of RE-001-node115-reference-oracle-persistence (a nonzero result suppresses the store). That packet
covers 0x53811a0 as a selected caller; the complete functions are new here.

**Observed**: offsets, constants, call targets, panic location, order of the calls in the callers. **Inferred**: `native_px` for +0x7a8 and
`usdt_usdc_px` for +0x7a0 (names from RE-010-node115-oracle-refresh; the action has the fields `usdtUsdcPx` and `nativePx`, two values of the
same type stay in declaration order in memory, and the second one goes with flag 1); "chain byte"; "holds" for the result of 0x366f900.

**What the source shape shows.**
- The function does not return its out pointer in rax, although it returns a 0x70-byte result by pointer. LLVM leaves that out only if the
  function is private to its codegen unit and is only called directly. So it is a private helper of the caller's module.
- With error 0x158 the pointer to the text is stored in the unused payload of the error (+8). The length check returns the reference again
  (`Result<&String, L1Error>`) and was inlined by LLVM, not by rustc: a check that rustc inlines leaves no such store. Here it is a generic
  function with a closure.
- A held price leaves the function with an early `return Ok(())` in each arm. `if !holds { store }` gives one more instruction.

**Build devices**: `#[inline(never)]` on the function and on its caller; the crates `number`, `oracle` and `lookup` with stand-in bodies for the
called functions, two of which own a copy of the error drop glue; `l1err` with a 0x70-byte error whose payloads force a drop glue with a
possible write; constant parameters give the two state layouts one source. Any number of codegen units works (16 are used).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 8 referenced symbols: 5 different body; 2 equal body; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place<l1err::L1Error>` | `0x44e0810` | Action wire error_drop error drop copy (c44e0810 copy) at (RE-010-node115-error-drop-copies) | different body: 460 bytes built, 842 in the node |
| `core::ptr::drop_in_place<l1err::L1Error>` | `0x42320d0` | core::ptr::drop_in_place of the shared Error with address-taking I/O drop, calle (RE-001-i3925-vaults-error-drop) | different body: 460 bytes built, 842 in the node |
| `number::parse_decimal` | `0x43099f0` | exact decimal text with f64 fallback (RE-010-i3914-l1-shared-relocations-wave1) | different body: 69 bytes built, 502 in the node |
| `number::Decimal::to_f64` | `0x5c44b40` | rust_decimal 1.36.0 (overflow-checks): _ZN80_$LT$rust_decimal..decimal..Decimal$ (RE-002-node115-vendor-overflow-census) | different body: 76 bytes built, 669 in the node |
| `oracle::holds` | `0x366f900` | Reference oracle special-price duration check (RE-007-risk-duration-115) | different body: 96 bytes built, 740 in the node |

Panic locations in first-party files: the node names `l1/src/dex_registry/clearinghouses.rs:17:33`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-special-price-update/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-special-price-update/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

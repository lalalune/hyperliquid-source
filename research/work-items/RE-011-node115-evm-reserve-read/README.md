# HyperEVM read precompile 0x0812: borrow-lend reserve state (0x38e64b0)

- Component: evm; dependencies: none. Issues: #3918.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `47af72b87d`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (2,191 bytes, 2,021 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x38e64b0` | 2,191 | main | `HyperEVM read precompile 0x0812 borrow-lend reserve state` |

Builds: `main` is `harness/Cargo.toml`, 2 units.

The callback `0x38e64b0` (2,191 bytes) answers a read of one borrow-lend reserve. Observed in the node code:

- Entry: `len > 2000` and `1000 + 33 * len > gas_limit` both end in the same Err value (niche word `0x8000000000000001`, read here as OutOfGas). The input is one ABI uint64, decoded by `0x3897200` under a panic guard; a decoding error or a panic gives the text "Invalid input".
- Checks: token `>= [spot+0x38]` gives node error 0xfa with the token; a token that is missing from the map at state+0x58 gives 0xf1/0. A second lookup and both fallible helpers (`0x36a08b0` and the call after it) give 0xf1/0x0c. These errors go through `0x46de430` and `0x3d4eb60`.
- Values: two products of 64-bit words divided by 100,000,000,000,000 (0 if the result does not fit u64), the yearly rate from `0x36a0b30`, a float product turned into u64, the words at +0x10 and +0x18 of the row, and the word at +8 divided by a constant if the row's tag is 1.
- Reply: eight ABI words (256 bytes). The output costs 33 per byte with saturating arithmetic, and the sum is compared with the limit again.

Inferred: every name (borrowed, supplied, rate, utilization, balance, oracle price, loan-to-value) and the stand-in types; only offsets, sizes and call targets are observed. The tag with a word at +8 is modelled as an enum of which only the value 1 is known.

What decided the match:

- The part after the two entry checks is a function of its own that LLVM inlines. Its blocks then stand before the second OutOfGas block of the caller, so this block falls through to the return. Otherwise the tail merge inside block placement runs once more and turns `je found; jmp down` of both tree searches into `jne down; jmp found`.
- The callback's closure returns the eight values and the shared part encodes them, with the output gas computed in the same function. Otherwise the encoded buffer or the reply has several lifetime ends and gets a stack slot of its own (frame 0x148 or 0x168 instead of 0x128).
- The word at +0x18 is read before the float product and the word at +0x10 directly after it.
- The output gas has two equal `cmovae`: `match gas.overflowing_add(cost) { (sum, false) => sum, _ => gas.saturating_add(cost) }`. The node may have another spelling.

Build devices (no claim about the node): 2 codegen units, `#[inline(never)]` on helpers that the node calls, the `Heavy` weights on the units of `VecDeque` and `L1Map`, and the other callbacks of the shared harness as extra users of the read helpers.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 21 referenced symbols: 10 equal body; 6 different body; 3 not compiled by this harness; 2 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<alloc::boxed::Box<dyn core::any::Any + core::marker::Send>>` | `0x38fec20` | core (rustc-1.95.0-sysroot) _ZN4core3mem4drop17hed2e3b0d2fb1af42E [layout-equiva (RE-002-node115-wave20-alloc-drop-link) | different body: 99 bytes built, 130 in the node |
| `core::ptr::drop_in_place::<alloy_sol_types::errors::Error>` | `0x38f9750` | alloy-sol-types Error drop glue (RE-011-node115-i3918-step2-a) | different body: 191 bytes built, 213 in the node |
| `evm_reserve_read_0812::panic_message` | `0x452a890` | Boxed panic payload to owned string (RE-001-abi-payload-452a890) | different body: 446 bytes built, 541 in the node |
| `evm_reserve_read_0812::utilization_bps` | `0x36a08b0` | exchange BoleReserve::utilization_bps fixed-point u128 (RE-010-i3919-exchange-rodata-got-placements) | different body: 309 bytes built, 312 in the node |
| `core::ptr::drop_in_place<errors::NodeError>` | `0x3d57b80` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 333 bytes built, 842 in the node |
| `errors::describe` | `0x46de430` | Action error reply converter (RE-010-i3912-action-wire-relocations-wave2) | different body: 272 bytes built, 586 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-evm-reserve-read/harness/Cargo.toml
python3 -B research/work-items/RE-011-node115-evm-reserve-read/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

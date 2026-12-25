# RE-010 node #115: order placement of the borrow-lend backstop liquidator (three copies)

- Component: exchange; dependencies: none. Issues: #3919, #3916, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `97e772d72c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (4,290 bytes, 3,885 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x276e8c0` | 1,430 | main | `l1::backstop::place` |
| `0x5939610` | 1,430 | main | `l1::backstop::place` |
| `0x5939bb0` | 1,430 | main | `l1::backstop::place` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

## What the function does

`0x276e8c0`, `0x5939610` and `0x5939bb0` are one function in three copies for two layouts of the exchange state: `0x276e8c0` and `0x5939bb0` for the state with the order books at `+0x3ad8`, `0x5939610` for the one with `+0x4648`. They differ only in the routing function they call (`0x22e7620`, `0x5af1060`, `0x5af14e0`) and in the copies of two drop functions. The only caller of each is one copy of the backstop order function (`0x2c75420`, `0x560b5f0`, `0x560b7f0`).

1. The size is multiplied by about `1 - exp(-interval / constant)`, computed as `1 - (1 + x + x*x/2)` with `x = -interval / constant`. Without a time constant, or with one shorter than the interval, it is the whole size. A result that is not a number from 0 to 1 counts as 1.
2. The product is rounded towards zero, limited to the i64 range and to zero or more, and capped at `50,000,000,000,000 / price`.
3. The size is raised to `1.2 * minimum value / price`, rounded up. The minimum value of the pair comes from `0x3d1a070`. Nothing happens if the size is still zero.
4. An order (pair, side, price, size, reduce-only flag, time in force 1, no client id) goes to the routing function with the user and without extra inputs.
5. The reply is dropped. For a success, and for error 200 with the ninth empty payload, the lazily initialized build mode (`0x64f01c0`) is read first; nothing uses the value.

The behaviour agrees with `backstop_order_size` in `src/exchange/src/set_bole.rs`. Layouts read from the node: the first argument is `{Option<f64> constant, f64 interval at +0x10, 20-byte user at +0x18}`, the second `{pair, size, price, state at +0x18, side at +0x20, reduce-only at +0x21}`; the spot metadata is at `+0x90` of the state. The order has 72 bytes: size option `+0`, order kind `+0x10` with its tag at `+0x19`, price `+0x20`, pair `+0x28`, side `+0x30`, flag `+0x31`, client id `+0x32`.

## What the code shows about the source (inference)

* The order is written in the field order pair, side, price, size, flag, kind, client id. The price lies before the pair in memory, which fits a nonzero price type.
* The body is an inlined function that gets the user by value, and the user is still read after the order: only then is the user copied right before the call while its address is computed at the entry.
* The order is a temporary of the call, and the reply is matched in the same function.
* The build mode is a private static of its crate, reached through an inlined function.

## Harness and build devices

* `harness/errm` is the layout stand-in of the shared error (112 bytes, 418 variants) with more empty variants in the payload type of error 200. `harness/base` holds the build mode with a stand-in initializer. `harness/num` has the float helpers in a crate of their own, as in RE-004-i3908-qtys-finite-clamp-scale.
* `min_value` (`0x3d1a070`) and `route` are stand-ins, their bodies are not modelled. The first returns the same two values as the node function, because the caller's code depends on that range. The success value of the route has the size and the leading vector of the node's; its other fields only give the drop function some size.
* `note` is an empty function that keeps the user alive after the call; LLVM removes the call. `forget` is a second user of the success value's drop function. The two instances of `place` stand for the copies of the node; all three node functions are compared with the first.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 14 referenced symbols: 8 different body; 3 equal body; 2 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `l1::route::route` | `0x22e7620` | Spot order routing, reply at +0 (RE-007-risk-routes-115) | different body: 249 bytes built, 1198 in the node |
| `l1::route::route` | `0x5af1060` | Spot placement planning and adjusted reply reset, wide_plain (RE-007-risk-routes-115) | different body: 249 bytes built, 1137 in the node |
| `l1::route::route` | `0x5af14e0` | Spot placement planning and adjusted reply reset, short_plain (RE-007-risk-routes-115) | different body: 249 bytes built, 1137 in the node |
| `l1::backstop::min_value` | `0x3d1a070` | weight::scale (RE-004 i3908-b11 reconstruction; lead l1/src/spot_meta.rs) (RE-004-i3908-b11-spendable-freeze-and-collect) | different body: 139 bytes built, 395 in the node |
| `core::ptr::drop_in_place<errm::Error>` | `0x277e390` | exact copy of node115-re004-deploy-drop-50f0280; every callee and data referent  (RE-001-node115-exact-copy-registration) | different body: 842 bytes built, 755 in the node |
| `core::ptr::drop_in_place<errm::Error>` | `0x5951270` | ABCI action check result cleanup, inlined inner dispatch (RE-009-abci-check-drop) | different body: 842 bytes built, 815 in the node |
| `core::ptr::drop_in_place<l1::route::Receipt>` | `0x27774f0` | exact copy of node115-residual-spot-cleanup-2c89630; every callee and data refer (RE-001-node115-exact-copy-registration) | different body: 343 bytes built, 584 in the node |
| `core::ptr::drop_in_place<l1::route::Receipt>` | `0x59487f0` | core (rustc 1.95.0 sysroot) drop_in_place for (Vec<row>, L1Map<20-byte key, Vec< (RE-001-node115-p08-l1map-drops) | different body: 343 bytes built, 660 in the node |

Panic locations in first-party files: the node names `l1/src/qtys/mod.rs:848:1`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-exchange-backstop-orders/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-exchange-backstop-orders/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

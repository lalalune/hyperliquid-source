# Balance required for the priority bid of a spot order batch (0x2c2e7e0, 0x556d6c0)

- Component: orderbook; dependencies: none. Issues: #3915, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `fd25db259c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,976 bytes, 1,751 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c2e7e0` | 988 | main | `Balance required for the priority bid of a spot order batch, in the special token` |
| `0x556d6c0` | 988 | main | `Balance required for the priority bid of a spot order batch, in the special token` |

Builds: `main` is `harness/Cargo.toml`, 16 units.

**Role.** The functions compute the balance that the priority bid of a batch of spot orders requires, in the special token (HYPE). They do not compute what the orders themselves cost. The caller 0x592fd30 compares the Ok value of 0x556d6c0 (call at 0x5930573) with the result of 0x3c3b8e0 for the owner, a staking balance function, and answers with error 0xb8 when the requirement is larger. The rows are pairs of a spot pair number and the priority cost of an order in the quote token of the pair; the u32 is the priority bid in units of 1e-8. See [RE-010-node115-exchange-spot-orders](../RE-010-node115-exchange-spot-orders/), [RE-010-node115-exchange-priority](../RE-010-node115-exchange-priority/) and the readable model in `src/exchange/src/priority.rs` (`required_balance`).

Both functions (988 bytes each) come from one source, `exchange/src/cost.rs::spot`; only the called copy of the error drop differs (0x2c94f00, 0x5630000).

What the node code shows:

- Arguments: result pointer, state, a slice of 16-byte rows (pair number, priority cost) and the u32 priority bid.
- The state holds an optional token at +0x80, the special token (error 0x10a when it is absent), the spot metadata at +0x90 and a map from token to a u64 at +0x318 (ring or tree).
- For every row: bounds-checked lookup of the 32-byte pair row (panic location l1/src/spot_meta.rs:590:25), its second word is the token given to 0x3c49220 together with the amount. The results are added; overflow is error 0x6d.
- The value for the token comes from the map, else from 0x3c49360. 0x4217e60 converts the sum with it (flag 1).
- The result is multiplied by bid / 1e8 and rounded up. No conversion, or a factor above 1.01, is error 0x154. Then it is multiplied by 1.001 and cut, and 1,000,000 is added (saturating, reported to 0x4524e40 with location l1/src/qtys/impl_wei.rs:6:1). The Ok tag is 0x1a2.

Inferred: all names. The meaning of the rows, of the bid and of the token comes from the callers and from the packets linked above; the harness still calls the bid `rate`. The error type is a stand-in with the observed size (112 bytes), alignment (16) and the observed tags; its payloads are examples.

Build devices: a crate `l1` with 1 codegen unit, a crate `exchange`, 16 units in the final crate, `#[inline(never)]` on the compared function and on stand-ins of the callees, a second user of `convert` with another flag (otherwise LLVM removes the argument), blank lines that keep the node's line numbers. The sum over the rows is a method of the state, so it lies in another unit than its caller; this decides the copy of the unused error payload at +0x39f.

`perp` in the same file is the model of 0x2c2ebc0, 0x556daa0 and 0x556df00 (1,106 bytes each). It is NOT equal and not registered.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 11 referenced symbols: 8 different body; 2 equal body; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `l1::qtys::overflow_event` | `0x4524e40` | foundation overflow_event::overflow_event (RE-001-node115-overflow-event-identit (RE-001-node115-overflow-event-identity) | different body: 15 bytes built, 369 in the node |
| `l1::spot_meta::convert` | `0x4217e60` | Spot metadata rounded conversion called by the exchange leg check (Rust layout p (RE-010-node115-exchange-leg) | different body: 58 bytes built, 299 in the node |
| `l1::spot_meta::SpotMeta::ntl_to_wei` | `0x3c49220` | spot_meta::SpotMeta::token_scale_clamped (RE-004 i3908-b1 reconstruction; lead l (RE-004-i3908-spot-meta-and-px-diff) | different body: 26 bytes built, 305 in the node |
| `l1::spot_meta::SpotMeta::reference_px` | `0x3c49360` | assets SpotMeta::usdc_wei_per_base_sz (RE-004-node115-stream-e1-orderbook-assets (RE-001-node115-first-party-wave7-consolidation) | different body: 21 bytes built, 211 in the node |
| `core::ptr::drop_in_place<l1::error::Error>` | `0x2c94f00` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 519 bytes built, 842 in the node |
| `core::ptr::drop_in_place<l1::error::Error>` | `0x5630000` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 519 bytes built, 842 in the node |
| `core::ptr::drop_in_place<l1::error::Error>` | `0x2c94f00` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 519 bytes built, 842 in the node |
| `core::ptr::drop_in_place<l1::error::Error>` | `0x5630000` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 519 bytes built, 842 in the node |

Panic locations in first-party files: the node names `l1/src/spot_meta.rs:590:25`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-006-node115-order-cost-in-token/harness/Cargo.toml
python3 -B research/work-items/RE-006-node115-order-cost-in-token/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

# RE-010 #3924: bridge deposit credit, timed copy 0x54ee070, rebuilt

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison; the node is never run.

One complete first-party FDE, 1,557 bytes: `0x54ee070..0x54ee685`, the credit that follows a decided bridge
deposit vote in the timed state layout. Its callers are `0x5869a22` (inside the timed deposit vote `0x5869820`) and
`0x58c3580`. The behaviour of the same function in the direct layout (`0x2c00e90`) is described in
[RE-011-node115-bridge-deposit-credit](../RE-011-node115-bridge-deposit-credit/README.md).

## What is compared

- Text: the FDE extent is exact. With each of the 39 operands set to the address stated in `verify.py`, all
  1,557 bytes equal the node (1,425 bytes are equal before any operand is placed).
- CIE, CFI and the exception table (LSDA) equal the node.
- Direct callees must be FDE starts. GOT slots are checked by their content. The two float constants of the
  u64-to-f64 conversion, the 1e6 divisor, the unwrap panic text, the error vtable (size 112, alignment 16,
  drop and `Debug`) and the vtable of the `try_into` error (size 0, alignment 1) are compared by content.
- Method, stated plainly: the operand addresses come from the node. They are checked (FDE start, GOT content,
  constant bytes), but they are not produced by a link of this source.

## Source and build

`credit.rs` is the function and stand-ins for its callees. `events.rs` is the event type and log function of
[RE-010-node115-vote-event-handlers](../RE-010-node115-vote-event-handlers/README.md) with one variant
renamed. `main.rs` is the binary crate. rustc 1.95.0, `-Copt-level=3 -Coverflow-checks=yes`, ThinLTO.
`credit.rs` is a library crate with 2 codegen units. With 6 units the comparison also passes (only
records.json, which pins the 2-unit build, differs); 1, 3, 4, 5, 8 and 16 units fail it (offline.log;
`DEPOSIT_CREDIT_CGU` sets the count).

## Findings for other functions

- `#[global_allocator]` must be in the binary crate, not in the crate of the function. Otherwise
  `__rust_alloc` is inlined into `_rjem_malloc` before MemCpyOpt, which then cannot prove that the new box does
  not alias the source and writes `vec![user]` with a memmove: the 16-byte load comes before the 4-byte tail.
  The node has the memcpy order (tail first).
- A stand-in callee that LLVM can prove does not unwind loses its call-site entry in the LSDA. `credit` calls an
  opaque function so that its call site keeps the landing pad that the node has.
- The DEX total at `+0x4a8` is added through `&mut i64` with the saturating result written in the overflow
  arm (`add_to`); a by-value helper keeps the wrong register for the checked sum.
- The two additions to the user totals share one panic location in the node (`l1/src/qtys/impl_ntl.rs` line 683,
  column 1), so their helper is not `#[track_caller]`. The DEX total uses `l1/src/qtys/mod.rs` line 834 and the
  `try_into` unwrap line 847, both column 1 (generated code). The `unwrap` of DEX 0 is at
  `l1/src/dex_registry/clearinghouses.rs` line 17, column 33. These strings are read from the node; the
  locations in the rebuild differ and are placed, not compared.
- The node calls one hash function `0x4717440` for both the DEX user table and the spot user table. The rebuild
  has two identical instances; the plan points both at `0x4717440`.

## Open

- The recording copy `0x54ee690` (1,564 bytes, state above `+0x7c0` moved by `0xb70`, log sink `0x51fb310`)
  and the direct copy `0x2c00e90` (1,256 bytes, other shape) are not compared here.
- Callees are referenced only: `0x44d6680` (finish the deposit), `0x54ef2c0` (pay what waits for a new
  account), `0x4472ea0` (credit the account), the map helpers, `0x582c250` (`or_default`) and `0x4524e40`
  (overflow event).
- All names are guesses. The component identity gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies (the harness uses the vendored `indexmap`
2.10.0 of `src/node115-risk-spot-hold-release/vendor`).

```sh
p=research/work-items/RE-010-node115-deposit-credit-apply
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_deposit_credit_apply_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output.

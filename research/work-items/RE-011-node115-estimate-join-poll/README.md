# RE-011: JoinHandle poll of the eth_estimateGas worker

- Component: foundation; dependencies: vendored-crates. Issues: #3922, #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `38a43da8fe`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (524 bytes, 455 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2e4af00` | 524 | main | `<tokio::runtime::task::join::JoinHandle<core::result::Result<u128, estimate_join::api::EstimateError>> as core::future::future::Future>::poll` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

`0x2e4af00` (524 bytes) is Tokio 1.53.1's `<JoinHandle<T> as Future>::poll` for the blocking task of `eth_estimateGas`: its only caller is the handler poll `0x2a225c0` (at `0x2a22a11`). [RE-011-i3922-simulation-joins](../RE-011-i3922-simulation-joins/README.md) matched the drop of the poll's result (`0x2deed90`) and left this poll open with 363 of 524 bytes; the open question there was why the node has the tag test and the release of the panic payload inline where the budget is used up.

Observed:

* The result is 96 bytes, moved with aligned 16-byte loads and stores, with a one-byte tag at `+0`: `0x27` pending, `0x26` a failed join with an optional boxed payload at `+0x10` and `+0x18`, `0x25` a value that owns nothing, everything else the API error, dropped by `0x2dfd080`.
* Tokio's task budget is read from the thread-local block at `-0x1130` (`+0x44` constrained, `+0x45` remaining, `+0x48` state of the destructor). With no budget left the waker is deferred (`0x5cf3b90`, location `task/coop/mod.rs:397:13`), pending is stored, and the local result, still pending, is tested and dropped.

Two properties of the API error decide this function, and both were found with LLVM's inlining remarks:

* The error's destructor must be a function of its own. When it has only one user in the unit, it is inlined into the drop of the result, whose cost is then 1,940 instead of 225 (limit 250), and that drop stays a call.
* The test of a result that is known to be pending is kept only if its address may have escaped. The error has a nested enum of 38 variants (`0x2dffc10`), and variant 22 of it owns optional `bytes::Bytes`: their release passes the address of a field to a function pointer. With an error model that has no such variant LLVM removes the whole block (363 bytes).

The error model in `src/api.rs` has the variants of [RE-005-node115-error-drop-glue](../RE-005-node115-error-drop-glue/README.md), with `bytes` 1.11.1; the value is a `u128`, which gives size and alignment.

Build devices: 16 units, and two further users of the error's destructor in `main` (a function pointer to it, and the poll of a second join handle whose output contains the error). They say nothing about the node's own code.

Inferred: the names, and that the value of the task is a plain 128-bit number; the code only shows that it owns nothing.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 10 referenced symbols: 7 equal body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Panic locations in crates that the node builds from its own `z_vendor` copy (`tokio/src/task/coop/mod.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-estimate-join-poll/harness/Cargo.toml
python3 -B research/work-items/RE-011-node115-estimate-join-poll/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

# RE-002: tokio task::spawn for three first-party futures, with its callees in the same unit

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `7cef5c6c7e`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (1,593 bytes, 1,329 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2b13a30` | 515 | main | `tokio::task::spawn::spawn::<tk::sa::{closure#0}>` |
| `0x2b13c40` | 515 | main | `tokio::task::spawn::spawn::<tk::sb::{closure#0}>` |
| `0x5a8fd20` | 563 | main | `tokio::task::spawn::spawn::<tk::sc::{closure#0}>` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

`tokio::task::spawn::spawn` (tokio 1.53.1) for futures of 0x3a8, 0x398 and 0xd00 bytes: `0x2b13a30` (515), `0x2b13c40` (515) and `0x5a8fd20` (563 bytes, with stack probes).

Observed in the node code: the task id comes from an atomic counter; the closure of `spawn_inner` holds two references first and the future after them at `+0x10`, and it is moved through four `memcpy` calls; the thread-local context is entered, its handle tag (2 none, 1 multi-thread, otherwise current-thread) selects `bind_new_task` or `current_thread::Handle::spawn`, and the error path drops the future and panics with the caller's location. The futures are dropped by `0x2aa96b0`, `0x2aac510` and `0x5a59630`; `0x2aa96b0` and `0x2aac510` are known as the drop glue of two consensus connection readers. Each `spawn` has one caller (`0x29f7280`, `0x29f7780`, `0x5a7e540`).

Inferred: all names, and that the futures are `async` blocks. That follows from the layout: a coroutine has no niche, so the two references come first; a stand-in struct with a `Vec` puts the future first.

What decided the match: `bind_new_task` and `current_thread::Handle::spawn` are `#[track_caller]` but do not use the location. The already matched `spawn` instances of other crates (for example `0x16bcda0`) load a `Location` into `rcx` for them; these three do not. LLVM replaces an unused argument in the callers only when caller and callee are in the same module, and it inlines both callees when everything is in one unit. The bodies are equal when `task::spawn`, `multi_thread::handle` and `current_thread` share a codegen unit and `scheduler::Handle::spawn` is in another one. The unit count of the library and the filler were searched for that partition with `-Zprint-mono-items`; variants with another partition gave `spawn` bodies of 479 to 1,156 bytes or inlined `spawn`.

Build devices: a library crate `tk` at three codegen units and a small driver that links it; three more spawned futures and the filler module `pad` (both only move the unit borders); `#[inline(never)]` spawners; stand-in futures whose size is set by an array length and whose drop glue is large enough to stay out of line; v0 symbol names, so that each instance has its own symbol.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 19 referenced symbols: 9 different body; 6 equal body; 2 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<tokio::runtime::scheduler::multi_thread::handle::Handle>::bind_new_task::<tk::sa::{closur` | `0x2b3f030` | tokio 1.53.1 _ZN5tokio7runtime9scheduler12multi_thread6handle6Handle13bind_new_t (RE-002-node115-tokio-multi-dispatch-link) | different body: 588 bytes built, 227 in the node |
| `<tokio::runtime::scheduler::multi_thread::handle::Handle>::bind_new_task::<tk::sb::{closur` | `0x2b3f4e0` | tokio 1.53.1 _ZN5tokio7runtime9scheduler12multi_thread6handle6Handle13bind_new_t (RE-002-node115-tokio-multi-dispatch-link) | different body: 588 bytes built, 227 in the node |
| `<tokio::runtime::scheduler::multi_thread::handle::Handle>::bind_new_task::<tk::sc::{closur` | `0x5aa6d90` | tokio (1.53.1) _ZN5tokio7runtime9scheduler12multi_thread6handle6Handle13bind_new (RE-002-node115-tokio-peer-link) | different body: 603 bytes built, 239 in the node |
| `<tokio::runtime::scheduler::current_thread::Handle>::spawn::<tk::sa::{closure#0}>` | `0x2b3fb20` | tokio 1.53.1 _ZN5tokio7runtime9scheduler14current_thread6Handle5spawn17h97194805 (RE-002-node115-tokio-current-dispatch-link) | different body: 613 bytes built, 269 in the node |
| `<tokio::runtime::scheduler::current_thread::Handle>::spawn::<tk::sb::{closure#0}>` | `0x2b3fd40` | tokio 1.53.1 _ZN5tokio7runtime9scheduler14current_thread6Handle5spawn17h97194805 (RE-002-node115-tokio-current-dispatch-link) | different body: 613 bytes built, 269 in the node |
| `<tokio::runtime::scheduler::current_thread::Handle>::spawn::<tk::sc::{closure#0}>` | `0x5aa7240` | tokio 1.53.1 _ZN5tokio7runtime9scheduler14current_thread6Handle5spawn17h75c93a65 (RE-002-node115-tokio-spawn-dispatch-link) | different body: 628 bytes built, 219 in the node |
| `core::ptr::drop_in_place::<tk::sa::{closure#0}>` | `0x2aa96b0` | Consensus network connection reader future drop_in_place (RE-012-node115-agy-transport-evmrpc-b1) | different body: 481 bytes built, 850 in the node |
| `core::ptr::drop_in_place::<tk::sb::{closure#0}>` | `0x2aac510` | Consensus external-tx connection reader future drop_in_place (RE-012-node115-agy-transport-evmrpc-b1) | different body: 481 bytes built, 698 in the node |
| `core::ptr::drop_in_place::<tk::sc::{closure#0}>` | `0x5a59630` | nothing | different body: 481 bytes built, 451 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`tokio/src/runtime/context/current.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-tokio-spawn-same-unit/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-tokio-spawn-same-unit/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

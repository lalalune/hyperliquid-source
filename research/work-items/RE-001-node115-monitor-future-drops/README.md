# RE-001: drop glue of the supervised thread's monitor task in three more places

- Component: foundation; dependencies: rust-core. Issues: #3906, #11390, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `18c3f14a0f`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (1,866 bytes, 1,582 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x1473a20` | 658 | u6 | `core::ptr::drop_in_place<base::thread_spawn_forever<user::start::{{closure}}>::{{closure}}>` |
| `0x15bad10` | 585 | u3 | `core::ptr::drop_in_place<tokio::task::spawn::spawn_inner<base::thread_spawn_forever<user::start::{{closure}}>::{{closure}}>::{{closure}}>` |
| `0x15f6cc0` | 623 | u3 | `core::ptr::drop_in_place<base::thread_spawn_forever<user::start::{{closure}}>::{{closure}}>` |

Builds: `u3` is `harness/Cargo.toml`, units as in its profile; `u6` is `harness/Cargo.toml`, units as in its profile.

Three copies of one destructor: the future of the Tokio task that `thread_spawn_forever` (`base/src/lu.rs`) starts to watch an OS thread. [RE-015-node115-supervision-monitor-drop](../RE-015-node115-supervision-monitor-drop/README.md) matched the copy of the `base` crate (`0x15e0270`, 570 bytes); these are the copies of crates that call the launcher, and the one inside `tokio::task::spawn`.

Offsets below are those of the future. `0x1473a20` and `0x15f6cc0` drop the future itself; `0x15bad10` drops the closure of Tokio's `spawn_inner`, which holds the same future at `+0x10` (its state byte is read at `+0xca`).

Observed in all three: the state byte is at `+0xba`. State 0 drops the `JoinHandle<()>` (`pthread_detach` of `+0xb0`, then the thread `Arc` at `+0xa0` and the packet `Arc` at `+0xa8`) and the one-shot `Sender<String>` at `+0`. State 3 first drops the pending wait when both nested states (`+0x98`, `+0x90`) are 3: the runtime handle `Arc` at `+0x28`, selected by the byte at `+0x20`, and the `Option<Timer>` at `+0x30`. The sender is dropped by setting bit 1 of the word at `+0x30` of its `Arc` with a compare-exchange loop, calling the stored waker (`+0x20`, `+0x28`) when a receiver waits, and releasing the `Arc`.

The copies differ in two ways, and both come from the codegen unit that holds them:

* `0x1473a20` and `0x15f6cc0` have a second set of landing pads that releases the packet `Arc` at `+0xa8`. As the RE-015 packet found, they are kept when the unit does not know that std's `Arc<thread::Inner, System>::drop_slow` cannot unwind. `0x15bad10` and `0x15e0270` do not have them.
* `0x15f6cc0` keeps the sender's pointer in `r15` and releases it after the waker call; the other two load `+0` again after that call and test it again.

Callers in the node: `0x1473a20` is called by the `Stage` drop `0x146c4b0` and two `raw::dealloc` bodies (`0x146e930`, `0x146ec10`); `0x15f6cc0` by the `Stage` drop `0x15eedd0`, `set_stage` `0x16000a0` and two `Cell` drops; `0x15bad10` only by `tokio::task::spawn` at `0x15c98c0`.

The harness has two library crates: `base` with the launcher (after `src/node115-base/src/supervision.rs`; Tokio 1.53.1) and `user`, which calls it, so that the generic task is compiled there. `seconds` stays live across the timer await through a `debug_assert!`, as in the source of the earlier packet; this gives the 0xc0-byte layout. The lockfile is that of the supervision packet.

Build device: the unit count of `user`. 3 units give `0x15bad10` and `0x15f6cc0`, 6 units `0x1473a20` and `0x15f6cc0`; 4 units give `0x1473a20` and the known `0x15e0270`. The counts only place the glue beside or away from the code that imports std's thread functions. They say nothing about the unit count of the node's crates.

Inferred: names and the Rust source. The thread body, the names of the calling crates and the report texts of the harness are stand-ins; none of them occurs in these functions.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 17 referenced symbols: 10 equal body; 5 different body; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place<core::option::Option<tokio::runtime::Timer>>` | `0x15bf440` | rustc 1.95.0 _ZN4core3ptr70drop_in_place$LT$core..option..Option$LT$tokio..runti (RE-002-node115-tokio-runtime-drops-link) | different body: 210 bytes built, 136 in the node |
| `core::ptr::drop_in_place<core::option::Option<tokio::runtime::Timer>>` | `0x15f5af0` | rustc 1.95.0 _ZN4core3ptr70drop_in_place$LT$core..option..Option$LT$tokio..runti (RE-002-node115-tokio-runtime-drops-link) | different body: 210 bytes built, 136 in the node |
| `core::ptr::drop_in_place<core::option::Option<tokio::runtime::Timer>>` | `0x1472b90` | rustc 1.95.0 _ZN4core3ptr70drop_in_place$LT$core..option..Option$LT$tokio..runti (RE-002-node115-tokio-runtime-drops-link) | different body: 210 bytes built, 136 in the node |
| `core::ptr::drop_in_place<tokio::sync::oneshot::Sender<alloc::string::String>>` | `0x15bfa20` | hyper (0.14.16,1.6.0) _ZN4core3ptr44drop_in_place$LT$hyper..upgrade..Pending$GT$ (RE-002-node115-thinlto-external-slots-link) | different body: 155 bytes built, 135 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x15c2d00` | alloc (rustc-1.95.0-sysroot) _ZN5alloc4sync16Arc$LT$T$C$A$GT$9drop_slow17h4914f6 (RE-002-node115-thinlto-import-link) | different body: 171 bytes built, 176 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-monitor-future-drops/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-monitor-future-drops/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

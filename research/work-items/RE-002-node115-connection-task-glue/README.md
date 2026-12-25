# Destructors of three connection futures: accept, connect and listen

- Component: foundation; dependencies: rust-core. Issues: #11390, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `d8dea0c282`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 5 complete functions of the node (4,115 bytes, 3,487 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2aa1640` | 1,113 | main | `core::ptr::drop_in_place::<task_drops::accept::accept<1, base::Status, u32, u32, u32, u32>::{closure#0}>` |
| `0x2aa3920` | 1,113 | main | `core::ptr::drop_in_place::<task_drops::accept::accept<1, base::Status, u32, u32, u32, u32>::{closure#0}>` |
| `0x2ac5980` | 747 | main | `core::ptr::drop_in_place::<task_drops::connect::connect::{closure#0}>` |
| `0x2ca8740` | 747 | main | `core::ptr::drop_in_place::<task_drops::connect::connect::{closure#0}>` |
| `0x5a5c3f0` | 395 | main | `core::ptr::drop_in_place::<task_drops::listen::listen::{closure#0}>` |

Builds: `main` is `harness/Cargo.toml`, 3 units.

The harness writes three small async bodies and compares only the `drop_in_place` that rustc generates for them.

What the node code shows:

- 0x2aa1640 and 0x2aa3920 (1,113 bytes each, equal but for four callees) drop a future with its state byte at +0x15d.
  State 0 drops the captured values: a 0xb0-byte owner at +0x98, a stream at +0, handles at +0x148 and +0x150.
  States 3 and 4 wait for a nested future. Each of the two waits has two inner levels, with state bytes at
  +0x2fe0/+0x2fda and +0x2f80/+0x2f7a. The state 3 wait still owns the stream (state byte +0x2ff0).
  Three drop flags (+0x15e to +0x160) belong to one captured handle and two fields of the 0xb0-byte owner. The owner is
  dropped field by field, so parts of it are moved out in the second half. Four more flags (+0x161 to +0x164) are
  only cleared: they belong to values whose type has no destructor.
- 0x2ac5980 and 0x2ca8740 (747 bytes each) drop an async fn with its state byte at +0x13f and seven drop flags. It opens two
  sockets one after the other (+0xa0, +0xc8) and waits a third time with the same kind of nested future at +0x190.
- 0x5a5c3f0 (395 bytes) drops a future with its state byte at +0x888: it owns two pairs of a handle and a 0x318-byte value,
  waits for a socket (state 3), then waits with the socket at +0x860 (state 4).

Observed are offsets, sizes, order, flags and callees. Names, the purpose of each value, and the order of the
statements between two waits are inferred; any body that keeps the same values alive gives the same destructor.

Build devices: stand-in types (`Bulk`, `Pair`, `Single`, `Work`) replace values whose own destructors are separate
functions of the node, with the size and niche that give the observed offsets; an unwinding boxed part in each;
an upstream crate `base` that releases each shared handle, so that the tasks call `Arc::drop_slow` through a slot;
extra users of the inner destructors (`timers`, `parts`, `sockets`); 3 codegen units.
The binding of a stand-in's destructor to an address says only that the call is at the same place.
The two members of each twin pair are compared with one compiled body and have their own callee bindings.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 48 referenced symbols: 32 different body; 13 equal body; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<task_drops::parts::Bulk<30, 9, u64>>` | `0x2ab0370` | Listener retry cancellation (RE-002-node115-tokio-retry-cancel-link) | different body: 426 bytes built, 292 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Bulk<30, 9, u64>>` | `0x2c96930` | Listener retry cancellation (RE-002-node115-tokio-delay-drops-link) | different body: 426 bytes built, 287 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Bulk<30, 9, u64>>` | `0x5a4b7b0` | Listener retry cancellation (RE-002-node115-tokio-delay-drops-link) | different body: 426 bytes built, 287 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Bulk<55, 31, u64>>` | `0x5a59fb0` | lock-guarded peer status state: four hash sets, a name, an optional last error a (RE-012-node115-node-runtime-drop-glue-wave20) | different body: 426 bytes built, 425 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Bulk<90, 32, u64>>` | `0x5a3dc70` | drop_in_place::<S163> (RE-012-i3927-node-runtime-first-party-logic-wave12) | different body: 426 bytes built, 163 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Bulk<6, 1, task_drops::parts::Flag>>` | `0x2ab1370` | Disable worker signer request drop (RE-012-i3927-node-runtime-relocations-wave3) | different body: 565 bytes built, 156 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Bulk<10, 0, task_drops::parts::Lead>>` | `0x2ab9750` | rustc 1.95.0 _ZN4core3ptr57drop_in_place$LT$net_utils..tcp..asynchronous..Stream (RE-002-node115-tokio-optional-stream-link) | different body: 565 bytes built, 184 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Pair<0, 30>>` | `0x5a4c110` | drop_in_place::<S193> (RE-012-i3927-node-runtime-first-party-logic-wave12) | different body: 279 bytes built, 193 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Pair<1, 20>>` | `0x2ac03f0` | Consensus channels: drop Counted<UnboundedSender<String>> (RE-008-node115-consensus-identity-batch-15) | different body: 279 bytes built, 270 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Pair<1, 20>>` | `0x2ca3f80` | Consensus channels: drop Counted<UnboundedSender<String>> (RE-008-node115-consensus-identity-batch-15) | different body: 279 bytes built, 270 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Pair<1, 21>>` | `0x2ac1ea0` | Consensus channels: drop Counted<UnboundedSender<Task>> (RE-008-node115-consensus-identity-batch-15) | different body: 279 bytes built, 270 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Pair<1, 21>>` | `0x2ca5710` | Consensus channels: drop Counted<UnboundedSender<Task>> (RE-008-node115-consensus-identity-batch-15) | different body: 279 bytes built, 270 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Work<24, 33, (), u64>>` | `0x5a3a360` | drop_in_place of an async state machine (state byte +0xe8; state 3 drops a tokio (RE-008-node115-coroutine-drop-2a93410) | different body: 426 bytes built, 313 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Work<471, 0, task_drops::accept::Hello<u32, ` | `0x2aa1c40` | drop_in_place of the greeting-read future of the node/src/connections.rs:224 str (RE-002-node115-rust-core-p04-drops) | different body: 564 bytes built, 316 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Work<473, 1, (), u64>>` | `0x2aa59f0` | nothing | different body: 564 bytes built, 1206 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Work<473, 1, (), u64>>` | `0x2aa7750` | nothing | different body: 564 bytes built, 1206 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Work<487, 1, core::option::Option<()>, u64>>` | `0x2aa9d60` | drop_in_place::<S124> (RE-012-i3927-node-runtime-first-party-logic-wave9) | different body: 564 bytes built, 124 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Work<487, 1, core::option::Option<()>, u64>>` | `0x2aaaac0` | drop_in_place::<S124> (RE-012-i3927-node-runtime-first-party-logic-wave9) | different body: 564 bytes built, 124 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Work<488, 0, core::option::Option<task_drops` | `0x2aa7210` | drop_in_place::<S124> (RE-012-i3927-node-runtime-first-party-logic-wave9) | different body: 564 bytes built, 124 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Single<22>>` | `0x2ac1fb0` | Rust dependency template from (RE-002-node115-deps-wave-copies) | different body: 202 bytes built, 148 in the node |
| `core::ptr::drop_in_place::<task_drops::parts::Single<22>>` | `0x2ca5960` | Rust dependency template from (RE-002-node115-deps-wave-copies) | different body: 202 bytes built, 148 in the node |
| `core::ptr::drop_in_place::<task_drops::accept::Handles>` | `0x2ac0710` | Three handles: entry (RE-001-i3929-triple-state-bypass) | different body: 148 bytes built, 154 in the node |
| `<tokio::io::poll_evented::PollEvented<mio::net::tcp::stream::TcpStream> as core::ops::drop` | `0x26eace0` | tokio (1.53.1,1.53.3) _ZN87_$LT$tokio..io..poll_evented..PollEvented$LT$E$GT$$u2 (RE-002-node115-tokio-io-release-link) | different body: 545 bytes built, 149 in the node |
| `<tokio::io::poll_evented::PollEvented<mio::net::tcp::listener::TcpListener> as core::ops::` | `0x4ee53c0` | tokio (1.53.1) _ZN87_$LT$tokio..io..poll_evented..PollEvented$LT$E$GT$$u20$as$u2 (RE-002-node115-tokio-io-release-link) | different body: 545 bytes built, 156 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5a8c320` | alloc (rustc 1.95.0) Arc<T>::drop_slow, ArcInner 0x38 bytes, T = Mutex<L1Map<u64 (RE-001-node115-alloc-arc-drop-slow-payloads) | different body: 213 bytes built, 178 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5a8bae0` | exact copy of node115-sysinfo-bridge-5cc9be0; every callee and data referent is  (RE-001-node115-exact-copy-registration) | different body: 213 bytes built, 30 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5a8e320` | Arc::drop_slow layout witness, lock with 408-byte ring entries (RE-001-node115-foundation-lock-finalizers) | different body: 213 bytes built, 160 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5a8e800` | Arc::drop_slow layout witness, lock with 40-byte ring entries (RE-001-node115-foundation-lock-finalizers) | different body: 213 bytes built, 160 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5a8c110` | Arc::drop_slow of the locked rejection log (RE-012-node115-node-runtime-rejection-task) | different body: 213 bytes built, 100 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5a8ca60` | Arc::drop_slow layout witness, 24-byte ring and three trees (RE-001-node115-foundation-dual-observers) | different body: 213 bytes built, 847 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5a8c9f0` | Arc slow release (Arc payload +16 allocation 2944) (RE-001-i3906-arc-release-pair) | different body: 213 bytes built, 100 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5a8ec60` | nothing | different body: 213 bytes built, 430 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-connection-task-glue/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-connection-task-glue/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

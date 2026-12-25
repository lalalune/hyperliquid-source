# Destructor of the task that follows a peer, at 0x5a5c610

- Component: foundation; dependencies: rust-core. Issues: #11390 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `c061cd8fe8`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,151 bytes, 1,027 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5a5c610` | 1,151 | main | `drop_in_place of the peer-following task, async state machine with state byte +0x1a5` |

Builds: `main` is `harness/Cargo.toml`, 1 units.

The harness holds an ordinary Rust future whose destructor compiles to the bytes of the node. Names, type arguments and the purpose of each await are inferred. Offsets, sizes, call targets, drop order and state numbers are observed.

* State byte at +0x1a5. The task owns a peer record at +0 (released by 0x5a4c1e0), a shared payload at +0x118 and a shared cache at +0x120.
* State 3 collects the first state: a nested future at +0x1b0 with tag +0x1250, its innermost work at +0x250, a `Vec<u32>` and a map part that its own start state holds at other offsets.
* From state 4 on the task also owns an index at +0x128 and a Tokio broadcast receiver at +0x178.
* State 4 waits for the next event (`Recv`, tags +0x208 and +0x1f8): its destructor takes the channel's lock at +0x28 and unlinks the waiter.
* State 5 awaits work at +0x1b8 (0x5a49fd0). Only this state clears the drop flags +0x1a6 to +0x1a8, which belong to the three parts of the event.
* State 6 awaits something without a destructor. Its jump table entry goes straight to the release of the receiver at +0x193.
* State 7 is a nested Tokio sleep (tags +0x240 and +0x238, handle at +0x1c8, timer entry at +0x1d8).

What decided the match: the entry of state 6. The first model (`tasks/src/follow.rs` in RE-002-node115-session-task-glue) kept the parts of the event in scope during state 6, so that state also cleared the three flags. The instructions were the same, but the jump table had another target and the blocks of the states had another order. The frequencies of equal switch targets differ only by rounding in LLVM, and that rounding depends on the control flow behind them. The event is now bound in an inner block that ends before state 6.

Build devices, no claim about the node: the task is a library crate with 2 codegen units under a thin driver. `weight.rs` is filler code that keeps `tokio::sync::broadcast` in a unit of its own. The crate `base` releases the shared handles once, so that they are called there. `Work`, `Bulk` and `Single` are stand-ins with the size, niche and unwinding destructor of parts that are separate node functions. `parts` in `follow.rs` is an extra user of the nested destructors, and plain word arrays only fix offsets.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 19 referenced symbols: 12 different body; 4 equal body; 1 static or table; 1 same length; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `parking_lot::raw_mutex::RawMutex::lock_slow` | `0x5bb59d0` | IP registry parking_lot contended lock (RE-012-node115-timed-acquire) | different body: 1709 bytes built, 1693 in the node |
| `core::ptr::drop_in_place<tasks::parts::Work<503_usize,63_u8,core::option::Option<alloc::ve` | `0x5a3c2b0` | drop_in_place of a gossip connect/bootstrap async state machine (state byte +0x5 (RE-001-node115-gossip-connect-future-drop) | different body: 564 bytes built, 326 in the node |
| `core::ptr::drop_in_place<tasks::parts::Single<62_u8>>` | `0x5249e80` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-hashbrown-residual-containers-link) | different body: 233 bytes built, 730 in the node |
| `core::ptr::drop_in_place<tasks::parts::Bulk<1_usize,61_u8,u64>>` | `0x5a404e0` | map with an inline vector form and a tree form, after a hash list, HashIndex (RE-012-node115-node-runtime-drop-glue-wave17) | different body: 564 bytes built, 328 in the node |
| `core::ptr::drop_in_place<core::option::Option<tokio::runtime::Timer>>` | `0x5a52490` | Listener timer entry drop (RE-002-node115-tokio-runtime-drops-link) | different body: 210 bytes built, 136 in the node |
| `core::ptr::drop_in_place<tasks::parts::Work<30_usize,64_u8,bool,u64>>` | `0x5a49fd0` | nothing | different body: 564 bytes built, 654 in the node |
| `core::ptr::drop_in_place<tasks::parts::Bulk<26_usize,60_u8,tasks::parts::Lead>>` | `0x5a4c1e0` | stream peer state, StreamPeer (RE-012-node115-node-runtime-drop-glue-wave16) | different body: 565 bytes built, 274 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5ce86d0` | alloc (rustc-1.95.0-sysroot) _ZN5alloc4sync16Arc$LT$T$C$A$GT$9drop_slow17ha60579 (RE-002-node115-tokio-scheduler-link) | same length, 8 fixed bytes differ |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5a8eef0` | alloc (rustc 1.95.0) Arc<T>::drop_slow, ArcInner 0x80 bytes, T = Mutex<client-ca (RE-001-node115-alloc-arc-drop-slow-payloads) | different body: 213 bytes built, 381 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5a8e230` | Shared payload: entry (RE-001-i3929-shifted-pair-callback) | different body: 213 bytes built, 233 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5ce8da0` | alloc (rustc-1.95.0-sysroot) _ZN5alloc4sync16Arc$LT$T$C$A$GT$9drop_slow17h4c45b5 (RE-002-node115-tokio-scheduler-link) | different body: 821 bytes built, 801 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5a8e5b0` | bound to symbol /^_ZN5alloc4sync16Arc\$LT\$T\$C\$A\$GT\$9drop_slow17h[0-9a-f]{16 (RE-002-node115-session-task-glue) | different body: 207 bytes built, 416 in the node |
| `<tokio::sync::broadcast::Receiver<T> as core::ops::drop::Drop>::drop` | `0x5969290` | tokio 1.53.1 (rustc 1.95.0) Drop for broadcast Receiver<Ev>: rx_cnt decrement, c (RE-010-i3924-broadcast-recv) | different body: 1102 bytes built, 463 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-follow-task-glue/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-follow-task-glue/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

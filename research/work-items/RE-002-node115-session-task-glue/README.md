# Destructors of the session, its limited task and a stream exchange

- Component: foundation; dependencies: rust-core. Issues: ['#11390', '#3929'].
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `739d9fa841`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (1,818 bytes, 1,593 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5a3ae50` | 596 | four | `core::ptr::drop_in_place<tasks::exchange::exchange::{{closure}}>` |
| `0x5a5b3b0` | 918 | main | `core::ptr::drop_in_place<tasks::session::session::{{closure}}>` |
| `0x5a5b750` | 304 | main | `core::ptr::drop_in_place<tasks::session::task<tasks::session::session::{{closure}}>::{{closure}}>` |

Builds: `main` is `harness/Cargo.toml`, 1 units; `four` is `harness/Cargo.toml`, 1 units.

The harness holds ordinary Rust futures whose destructors compile to the node's bytes. Names, type arguments and
the purpose of each future are inferred; offsets, sizes, call targets, drop order and state numbers are observed.

* `0x5a5b3b0` (918 bytes, `tasks/src/session.rs`, `session`): state byte at +0x140. It owns a 0x98-byte stream at +0,
  a log handle at +0xb8, two more handles at +0xc0 and +0xc8 and a last one at +0xd0. State 3 waits for a frame
  (future at +0x178, tag +0x3c1, inner read tag +0x1c0). State 4 writes an answer: optional vector of 0x190-byte rows at
  +0x170, encoded bytes at +0x198, innermost work at +0x1d8. The byte at +0x141 is a drop flag that only state 4 clears.
* `0x5a5b750` (304 bytes, `task`): that session under a time limit, with a log handle at +0x20 and two semaphore permits
  at +0x28; state byte at +0x14a0, nested tags at +0x1498 and +0x1492. The registered unequal row
  `node115-duplicated-landing-tail-5a5b750` modelled only the shape of its landing pads.
* `0x5a3ae50` (596 bytes, `exchange`): one question on a borrowed stream under a time limit; it also owns the sending end
  of a Tokio broadcast channel at +0x98, whose release closes the channel. State byte at +0x918, nested tags at
  +0x910, +0x908 and +0x902.

What decided the match: the release of the handle at +0xd0 has no landing pad in the node (exception table, 0x36b to
0x396). The compiler knew that this release cannot unwind, although it calls it through a slot. That happens when the
first instance of `Arc<Version>::drop_slow` lies in the library crate that holds the task, and its content cannot unwind.

Build devices, no claim about the node: the tasks are a library crate with 5 codegen units (4 for the exchange) under a thin driver; the
crate `base` releases the other shared handles once, so that they are called there; `Work`, `Bulk`, `Pair` and `Single`
are stand-ins with the size, niche and unwinding destructor of parts that are separate node functions; `Behind` and
`Before` put plain words beside a future; `parts`, `waits` and `sockets` are extra users of nested destructors; the
futures of `limits!` are repeated per module; plain word arrays only fix offsets.

`tasks/src/follow.rs` is an unfinished model of `0x5a5c610` (1,151 bytes). All offsets agree, but the blocks of the states
have another order; it is not registered and stays in the crate because the unit partition was found with it.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 25 referenced symbols: 17 different body; 6 equal body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `parking_lot::raw_mutex::RawMutex::lock_slow` | `0x5bb59d0` | IP registry parking_lot contended lock (RE-012-node115-timed-acquire) | different body: 1709 bytes built, 1693 in the node |
| `core::ptr::drop_in_place<tasks::parts::Work<164_usize,54_u8,core::option::Option<()>,u64>>` | `0x5a41a80` | consensus drop_in_place of a struct holding a field at +0x70 and a nested struct (RE-008-node115-consensus-nested-arc-enum-drop-bytes) | different body: 564 bytes built, 124 in the node |
| `core::ptr::drop_in_place<tasks::parts::Work<88_usize,52_u8,core::option::Option<[u64; 4]>,` | `0x5a45860` | Buffer before pair: entry (RE-001-i3929-buffer-before-pair) | different body: 564 bytes built, 247 in the node |
| `core::ptr::drop_in_place<tokio::sync::broadcast::Sender<base::Event>>` | `0x5a3d650` | Cleanup: entry (RE-001-i3929-notification-count-guard) | different body: 137 bytes built, 128 in the node |
| `core::ptr::drop_in_place<tasks::parts::Work<36_usize,51_u8,u64,u64>>` | `0x5a462f0` | RPC body deadline cleanup (RE-012-i3911-transport-bound-relocations) | different body: 564 bytes built, 141 in the node |
| `core::ptr::drop_in_place<tasks::parts::Work<36_usize,51_u8,u64,u64>>` | `0x5a462f0` | RPC body deadline cleanup (RE-012-i3911-transport-bound-relocations) | different body: 564 bytes built, 141 in the node |
| `core::ptr::drop_in_place<tasks::parts::Work<45_usize,50_u8,u64,u64>>` | `0x5a47120` | RPC timed header cleanup (RE-012-i3911-transport-bound-relocations) | different body: 564 bytes built, 141 in the node |
| `core::ptr::drop_in_place<tasks::parts::Work<45_usize,50_u8,u64,u64>>` | `0x5a47120` | RPC timed header cleanup (RE-012-i3911-transport-bound-relocations) | different body: 564 bytes built, 141 in the node |
| `core::ptr::drop_in_place<tasks::parts::Work<84_usize,53_u8,u64,u64>>` | `0x5a59590` | Frame wire and optional body cleanup (RE-012-i3911-transport-bound-relocations) | different body: 564 bytes built, 160 in the node |
| `core::ptr::drop_in_place<tasks::parts::Bulk<10_usize,0_u8,tasks::parts::Lead>>` | `0x5a50650` | Stream drop on replacement (RE-002-node115-tokio-optional-stream-link) | different body: 565 bytes built, 184 in the node |
| `core::ptr::drop_in_place<tasks::parts::Bulk<10_usize,0_u8,tasks::parts::Lead>>` | `0x5a50650` | Stream drop on replacement (RE-002-node115-tokio-optional-stream-link) | different body: 565 bytes built, 184 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5a8e800` | Arc::drop_slow layout witness, lock with 40-byte ring entries (RE-001-i3906-foundation-relocations-wave6) | different body: 213 bytes built, 160 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5a8c110` | Arc::drop_slow of the locked rejection log (RE-012-node115-node-runtime-rejection-task) | different body: 213 bytes built, 100 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5a8e320` | Arc::drop_slow layout witness, lock with 408-byte ring entries (RE-001-node115-foundation-lock-finalizers) | different body: 213 bytes built, 160 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5a8e5b0` | nothing | different body: 207 bytes built, 416 in the node |
| `tokio::sync::broadcast::Shared<T>::notify_rx` | `0x5963c70` | tokio (1.53.3) _ZN5tokio4sync9broadcast15Shared$LT$T$GT$9notify_rx17hd758ca475b9 (RE-002-node115-rust-vendor-wave6-census) | different body: 1000 bytes built, 1121 in the node |
| `<alloc::vec::Vec<T,A> as core::ops::drop::Drop>::drop` | `0x5b50990` | Consensus messages: <Vec<Loaded> as Drop>::drop (RE-008-node115-consensus-identity-batch-16) | different body: 238 bytes built, 183 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-session-task-glue/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-session-task-glue/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

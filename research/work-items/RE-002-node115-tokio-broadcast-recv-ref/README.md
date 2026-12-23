# RE-002: tokio broadcast Receiver::recv_ref for the three-Arc payload

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `54b0ce2566`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,190 bytes, 1,130 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x59640e0` | 1,190 | main | `tokio::sync::broadcast::Receiver<T>::recv_ref` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

The harness instantiates `tokio::sync::broadcast` (tokio 1.53.1, parking_lot 0.12.3, smallvec 1.16.6, all from the copies already in the repository) for the payload stand-in `Ev`, and `0x59640e0` (1,190 bytes) equals the compiled `Receiver<Ev>::recv_ref`.

Observed in the node code (offsets from the start of the Arc allocation): slot buffer pointer and length at `+0x10` and `+0x18`, the tail lock byte at `+0x28`, the tail position at `+0x30`, the waiter list at `+0x40` and the closed flag at `+0x50`. Every slot has its own lock byte at its start and its position at `+0x28`; both locks use the slow paths `0x5bb59d0` and `0x5bb5650`. The function returns a tag at the start of the result (1 closed, 2 lagged with the missed count, 3 with the slot pointer). Its panic locations are `tokio/src/sync/broadcast.rs` 1264:24 and 1281:20 (index checks) and `tokio/src/util/linked_list.rs` 125:9, the `assert_ne!` of `LinkedList::push_front`, which calls `0x5a5d3ea` through the GOT with all its arguments. The caller is the known `Recv<Ev>::poll` at `0x59d6520` (RE-010-i3924-broadcast-recv).

Inferred: the names, and the payload type. `Ev` (two Arcs with the second optional, or one Arc of a third type) is the layout stand-in of RE-010-i3924-broadcast-recv; the real payload type is not identified, and `recv_ref` depends only on its size and drop glue.

What decided the match: in one crate `assert_failed` is specialised for its constant arguments and called directly (1,175 bytes at 1 and 2 units), and at 3 or more units `push_front` stays out of line (1,132 bytes). With the channel users in a library crate at **one codegen unit**, linked from a small driver binary, `push_front` is inlined while `assert_failed` keeps its general form and its GOT call. The same library at 2, 3, 4, 6, 8 and 16 units gives 1,132 bytes.

Build devices: a second crate (`bc` is the library, `bcdrv` the driver that only takes function addresses), the unit count of `bc` in the profile, `#[inline(never)]` channel users (`drive` to `drive5`, `mk`, `send`, `dtx`), stand-in payload types in the crate `ty`.

Open: the constructor `0x5964590` (377 bytes, `broadcast::channel` for the same payload) has the same instructions as the build with 3 or more units (381 bytes), but the node places the `handle_alloc_error` block before the two capacity panics. It is not registered.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 6 referenced symbols: 4 equal body; 1 static or table; 1 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `parking_lot::raw_mutex::RawMutex::lock_slow` | `0x5bb59d0` | IP registry parking_lot contended lock (RE-012-node115-timed-acquire) | different body: 1709 bytes built, 1693 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`tokio/src/sync/broadcast.rs`, `tokio/src/util/linked_list.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-tokio-broadcast-recv-ref/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-tokio-broadcast-recv-ref/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

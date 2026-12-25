# Last reference of a lock-protected text table and of an LRU cache (0x5a8da20, 0x4ecece0)

- Component: foundation; dependencies: rust-alloc, vendored-crates. Issues: #3926, #11389, #11390.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `7bb432f6e0`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,265 bytes, 1,152 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x4ecece0` | 362 | arc | `<lru::LruCache<K, V> as Drop>::drop, 88-byte nodes, lru 0.16.3` |
| `0x5a8da20` | 903 | arc | `alloc::sync::Arc<Lock<Tracked>>::drop_slow, 0x730-byte allocation` |

Builds: `arc` is `harness/Cargo.toml`, 5 units.

**What it is.** Two last-reference paths of shared values of the consensus and startup tasks.

- 0x5a8da20 frees a 0x730-byte shared allocation: the value of an observed lock (a file name at +0x6c0, numbered text rows at +0x6d8 in a ring of
  40-byte rows or a tree, a boxed error at +0x710 whose first word is its table), then the lock's name (+0x20), its registration (+0x140, through
  the GOT to 0x15516f0), the two 680-byte observers (+0x168, +0x410, 0x5a39fb0) and the optional 48-byte-bucket record (+0x38, none when the
  nanoseconds at +0x138 are 1,000,000,000). 21 call sites in startup and signer tasks reach it through one slot.
- 0x4ecece0 is `Drop for LruCache` of lru 0.16.3 on hashbrown 0.16.1 with 88-byte nodes (72 bytes of key and value). Its only caller is 0x5a8bec0,
  the last-reference path of the 0x1498-byte allocation that RE-008-node115-agy-consensus-b2 covers.

**Observed**: offsets, sizes, drop order, call targets, panic locations. **Inferred**: all names; the split of the 72 bytes into key and value; the
fields without drop glue. The lock record is the model of RE-012-i3927-node-runtime-dec24-wave3, which matched the same value behind another owner
(0x2aa6610, 0x2c90dc0).

**What the source shape shows.**
- The capacity of the ring stays in a register across the loops that free the rows. LLVM can only do that before `__rust_dealloc` is resolved to
  jemalloc, so the glue of the ring and the shared allocation were in one codegen unit.
- The function loads the allocation from its argument (`mov rbx, [rdi]`), so its callers are in other units.

**Build devices**: stand-ins with an out-of-line `Drop` that may unwind for the registration (crate `lock`), the observers and the record writer;
`#[inline(never)]` users; a weight for the unit of `vec_deque`, one for the unit of the users and a filler function. The partition was found by
`hlm search` and says nothing about the node's units beyond the two points above.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 11 referenced symbols: 4 different body; 3 equal body; 2 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::collections::btree::map::IntoIter<u64, (alloc::string::String, u64)>>::dying_next` | `0x51e3a10` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | different body: 922 bytes built, 938 in the node |
| `<node115_consensus_shared_lock_arcs::opaque::Opaque<100, 21> as core::ops::drop::Drop>::dr` | `0x5a4d200` | Drop of the rolling record writer, with its last flush (RE-012-node115-node-runtime-rejection-task) | different body: 65 bytes built, 360 in the node |
| `<node115_consensus_shared_lock_arcs::opaque::OpaqueNiche<102, 84> as core::ops::drop::Drop` | `0x5a39fb0` | Observer cleanup layout witness, lock state (RE-001-node115-foundation-lock-observers) | different body: 65 bytes built, 414 in the node |
| `<lock::Registered as core::ops::drop::Drop>::drop` | `0x15516f0` | Remove lock name and all incident ordering edges (RE-001-node115-lock-registry) | different body: 61 bytes built, 1790 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`hashbrown-0.16.1/src/raw/mod.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-consensus-shared-lock-arcs/harness/Cargo.toml
python3 -B research/work-items/RE-008-node115-consensus-shared-lock-arcs/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

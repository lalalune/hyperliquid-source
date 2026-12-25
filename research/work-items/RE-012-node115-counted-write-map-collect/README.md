# RE-012 #3927: A counted profiled write on a rayon pool and a map collection under the read lock (0x4fcac10, 0x4fc6ad0)

- Component: consensus, node-runtime; dependencies: none. Issues: #3927.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `3d8b6f3c93`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (3,268 bytes, 2,956 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x4fc6ad0` | 1,985 | main | `profiled read: collect the 24-byte rows of a ring-or-tree map into a vector` |
| `0x4fcac10` | 1,283 | main | `counted profiled write closure: runs a job on the rayon pool of the owner under the write lock` |

Builds: `main` is `harness/Cargo.toml`, 4 units.

Both functions were registered as unequal candidates of RE-012-node115-node-runtime-profiled-locks-wave34, which describes their data and callers. The models of
the lock, the map, the job and its result come from that packet. New here are the source shape of the writer and the unit count of the collection.

0x4fcac10, write closure of the lock with a call counter

- Inside the outer lock scope 0x4f152a0. With tracking the time at which the writer began to wait is published at +0x118 while it waits for the raw lock at
  +0x6a8. The job runs through 0x59ec200 on the pool of the owner. Then: release, sample one in 50 (flag at +0x3f8), drain the overlap samples through
  0x47718a0 under their mutex, count the call through 0x4770c90, return the result.
- The candidate differed in the place of one `panic_in_cleanup` block. The writer is equal when the acquisition and the work are two closures handed to the
  measurement, when everything stands in the scope closure, and when the drain of the samples stands there too. With the drain in a function of its own, in
  either crate, one more terminate block remains (1,289 or 1,290 bytes). No out-pointer is needed: the closure returns its result.

0x4fc6ad0, collection under the read lock

- Builds the iterator of the map at lock+0x6b0 (sorted ring or B-tree, 24-byte rows) and hands it to 0x5accc80, which collects a vector of 24-byte elements.
- The source is that of the wave34 packet. At 16 codegen units one cleanup path copies the vector pointer after the capacity test, at 4 units before it, as in
  the node.

Inferred: all names, and the types of job, result, key and row; only sizes, offsets, alignment and ownership are modeled.

Build devices: 4 codegen units; `#[inline(never)]` on the outer scope and on the placeholders; the readers of 0x4fc4e60 and 0x4fc62e0, already matched in the
wave34 packet, as further users of the map; the crate `sampler` for everything outside the reading crate. 0x4fcac10 is equal at 2, 4, 8 and 16 units,
0x4fc6ad0 at 4 units, but not at 2, 8 and 16.

Open: the body behind 0x59ec200, the collector 0x5accc80 and the callers of the scopes.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 22 referenced symbols: 11 different body; 7 equal body; 3 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `counted_write::counted::install::<core::option::Option<counted_write::counted::Out>, count` | `0x59ec200` | bound to symbol /7counted7install/ (RE-012-node115-node-runtime-profiled-locks-wave34) | different body: 467 bytes built, 5861 in the node |
| `counted_write::l1reads::gather::<core::iter::adapters::map::Map<counted_write::l1map::L1Ma` | `0x5accc80` | <alloc::vec::Vec<([u8; 20], [u8; 4])> as alloc::vec::spec_from_iter_nested::Spec (RE-001-node115-map-iter-collectors) | different body: 60 bytes built, 867 in the node |
| `core::ptr::drop_in_place::<core::option::Option<counted_write::counted::Out>>` | `0x4f35b00` | core::ptr::drop_in_place, type not identified: 3 of 4 references agree (RE-002-node115-harness-rematch-05) | different body: 99 bytes built, 100 in the node |
| `core::ptr::drop_in_place::<<counted_write::counted::CLock<[u64; 142]>>::compute_write<core` | `0x4f34390` | core (rustc-1.95.0-sysroot) _ZN4core3ptr78drop_in_place$LT$alloc..vec..Vec$LT$hl (RE-002-node115-hashbrown-wave20-glue-link) | different body: 94 bytes built, 192 in the node |
| `parking_lot::raw_rwlock::RawRwLock::lock_exclusive_slow` | `0x5bb2440` | parking_lot 0.12.3 _ZN11parking_lot10raw_rwlock9RawRwLock19lock_exclusive_slow17 (RE-002-node115-vendored-p20-parking-lot) | different body: 4803 bytes built, 4525 in the node |
| `parking_lot::raw_rwlock::RawRwLock::unlock_exclusive_slow` | `0x5bb35f0` | parking_lot 0.12.3 _ZN11parking_lot10raw_rwlock9RawRwLock21unlock_exclusive_slow (RE-002-node115-vendored-p20-parking-lot) | different body: 1980 bytes built, 1700 in the node |
| `parking_lot::raw_mutex::RawMutex::lock_slow` | `0x5bb59d0` | IP registry parking_lot contended lock (RE-012-node115-timed-acquire) | different body: 1709 bytes built, 1693 in the node |
| `sampler::sample_one_in` | `0x1562120` | Random one-in-N sampler (RE-012-node115-timed-attempt-placement) | different body: 20 bytes built, 469 in the node |
| `sampler::drain` | `0x47718a0` | Drain writer delays and conditionally flush the report (RE-012-i3911-writer-drain) | different body: 45 bytes built, 1305 in the node |
| `sampler::finish` | `0x4770c90` | Runtime-bound per-minute lock call counter (RE-012-i3911-transport-fp-bound-relocations) | different body: 82 bytes built, 675 in the node |
| `sampler::record` | `0x4771f70` | net_utils/src/rw_lock.rs blocked-writer delay recorder (RE-002-node115-hashbrown-rwlock-entry-link) | different body: 22 bytes built, 633 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-012-node115-counted-write-map-collect/harness/Cargo.toml
python3 -B research/work-items/RE-012-node115-counted-write-map-collect/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

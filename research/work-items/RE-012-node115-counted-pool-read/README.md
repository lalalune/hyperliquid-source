# RE-012 #3927: Counted profiled read that copies a status record on a rayon pool (0x4fc4770)

- Component: node-runtime; dependencies: none. Issues: #3927.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `683425833c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,766 bytes, 1,627 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x4fc4770` | 1,766 | main | `counted profiled read closure: status record copied on the rayon pool of the owner, with chrono Utc::now` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

The function is the closure that the profiled reader-writer lock with a call counter runs inside its outer lock scope 0x4f253f0. RDI is the result,
RSI the closure environment {&lock, &owner, &call site}.

Observed in the node code

- The lock is the one of 0x4fc99a0 (RE-012-node115-node-runtime-profiled-locks-wave34): raw lock at +0x6a8, tracking at +0x28, sample flag at +0x6a0,
  call counter at +0xb20, enabling byte at +0xb40, protected value of 0x470 bytes with a record pointer at +0x450.
- With the guard held the operation runs on the pool at owner+0xb48: in place when the current worker belongs to it, through 0x59e8b20 from a worker
  of another pool, through 0x4f09eb0 from a thread that is no worker.
- It copies the record fields +0x10, +0x18, +0x28, +0x60 (12 bytes) and +0x10e8 (16 bytes) and then calls 0x1629690 for the last 12 bytes of the
  0x40-byte result.
- After the release: sample one in 50, report the overlap with a waiting writer to 0x4771f70, count the call through 0x4770c90 with wait and hold time.

What the source shape had to say for equal bytes

- The earlier candidate in the wave34 packet (1,770 bytes) differed in the test before the overlap report. There the report and the call counter were in
  a helper that is always inlined, so their common successor became the last block and the instruction selector inverted the condition. With both in the
  scope closure itself the successor precedes the report block and the test is the node's. The spelling of the condition does not matter.
- The reader is bound to a local before the call site is copied; otherwise the two loads from the environment swap.

The model of the record, the owner and the result comes from the wave34 packet. Inferred: all names, the meaning of the fields, and that the 16 bytes at
+0x10e8 are two floating-point numbers; the field types only reproduce the copies.

Build devices: `#[inline(never)]` on the outer scope and on the placeholders; the crate `sampler` for everything outside the reading crate.
The body is equal at 4, 8 and 16 codegen units and differs at 1 and 2.

Open: the callers of the scope and the bodies behind the two pool entries.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 14 referenced symbols: 6 equal body; 5 different body; 2 static or table; 1 same length. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<std::thread::local::LocalKey<rayon_core::latch::LockLatch>>::with::<<rayon_core::registry` | `0x4f09eb0` | std rustc 1.95.0 _ZN3std6thread5local17LocalKey$LT$T$GT$4with17hc7f0a930827e54e7 (RE-002-node115-deps-wave-join-owners) | same length, 237 fixed bytes differ |
| `<rayon_core::registry::Registry>::in_worker_cross::<<rayon_core::thread_pool::ThreadPool>:` | `0x59e8b20` | rayon_core 1.12.1 _ZN10rayon_core8registry8Registry15in_worker_cross17hb96fb95ec (RE-002-node115-deps-wave-join-owners) | different body: 413 bytes built, 437 in the node |
| `chrono::offset::utc::Utc::now` | `0x1629690` | chrono (0.4.38,0.4.41) _ZN6chrono6offset3utc3Utc3now17hc390f05eb5e8a662E (RE-002-node115-thinlto-constant-references) | different body: 264 bytes built, 261 in the node |
| `sampler::sample_one_in` | `0x1562120` | Random one-in-N sampler (RE-012-node115-timed-attempt-placement) | different body: 20 bytes built, 469 in the node |
| `sampler::finish` | `0x4770c90` | Runtime-bound per-minute lock call counter (RE-012-i3911-transport-fp-bound-relocations) | different body: 82 bytes built, 675 in the node |
| `sampler::record` | `0x4771f70` | net_utils/src/rw_lock.rs blocked-writer delay recorder (RE-002-node115-hashbrown-rwlock-entry-link) | different body: 22 bytes built, 633 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-012-node115-counted-pool-read/harness/Cargo.toml
python3 -B research/work-items/RE-012-node115-counted-pool-read/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

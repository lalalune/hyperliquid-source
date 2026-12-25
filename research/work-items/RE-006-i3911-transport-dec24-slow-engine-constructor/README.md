# RE-006 #3911 · Slow ABCI engine constructor, 0x5649680 (1,899 B)

Owner: `abci`, not transport. The transport function inventory ([reassigned.tsv](../RE-012-node115-transport-function-inventory/reassigned.tsv)) assigns `0x5649680` to abci: it is the slow ABCI engine builder reached through slot `0x64ebc98` and references `SlowAbciThreadPool::new` and `compute_write/spawn_slow_abci_driver_apply_block`; the `net_utils` lock code is inlined. Reassigned by the transport lead on 2026-12-24.

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
Static comparison only. Neither the capture nor the probe is run. No gate change.

[RE-012-node115-slow-engine-constructor](../RE-012-node115-slow-engine-constructor/README.md) records the caller and the
engine label; its own window is the state constructor 0x5a08f80, not this function.

## Result

| FDE | Bytes | Raw equal | Bound relocations | Equal literals | Other differences |
|---|---:|---:|---:|---:|---:|
| 0x5649680..0x5649deb | 1899/1899 | 1730 | 49 | 7 | 0 |

Filling each compiler relocation with its #115 destination reproduces the #115 bytes exactly. The FDE instructions and
exception table agree (`check_unwind` on `--rebuild`).

## What the function does

1. Makes the worker pool (3, 16, `SlowAbciThreadPool::new`).
2. Builds two one-entry limit maps for `compute_write/spawn_slow_abci_driver_apply_block`: 0.05 and 0.35.
3. Wraps the 0x470-byte state in the profiled read/write lock: two copies of the name, the global flag, the lock id
   (`net_utils/src/rw_lock.rs:110:14`), then the write and the read profile. The write profile gets clones of the maps.
4. Stores lock, pool and a minute counter (0, 60000, 525600, 0) in the result. The lock holds a second such counter.

## The flag is read with an ordered load

The global flag byte behind 0x64e5bf8 is read by a plain `movzx`, which does not show its ordering. The rest of the body
does: #115 keeps the pool pointer at +0x8 of the frame and reloads it at the end. With a relaxed load the compiler
forwards the pointer in a register and the function has 1,926 bytes. With `Acquire` or `SeqCst` it has the #115 bytes.
Those two give the same body, so this packet does not decide between them; the source uses `Acquire`.

## Assumptions and limits

- Rejected controls in [records.json](records.json): the relaxed load, swapped limits, and one spare function fewer.
- [lk.rs](source/lk.rs) is compiled in five codegen units and has two spare functions that stand for no #115 code. They
  move the unit split so that both halves of the B-tree insert share a unit. Without them the insert call is inlined
  differently (1,984 bytes). The node's own partition is not established by this.
- [base.rs](source/base.rs) and [net.rs](source/net.rs) are stand-ins: sizes, ownership and call shapes only. The lock
  models the layout of an unlocked `parking_lot` lock. No callee is credited here.
- The line and column of our lock-id call site differ from #115 and are not compared.
- Type and function names are descriptive.

## Reproduce

    python3 -B research/work-items/RE-006-i3911-transport-dec24-slow-engine-constructor/verify.py --self-test --rebuild

The rebuild uses `rustc` only (no crates, no `Cargo.lock`), twice, each with an empty `CARGO_HOME`, plus the source
controls. Output: [offline.log](offline.log).

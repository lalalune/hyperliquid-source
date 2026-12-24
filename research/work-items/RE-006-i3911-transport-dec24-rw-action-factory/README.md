# RE-006 #3911 · Compute-observer factory of the profiled read/write lock, 0x4772530 (1,203 B)

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
Static comparison only. Neither the capture nor the probe is run. No gate change.

This replaces the unequal window (1,212 bytes against 1,203) registered by
[RE-012-node115-rw-observers](../RE-012-node115-rw-observers/README.md). That packet records the call path and the lock
profile; they are not repeated here.

## Result

| FDE | Bytes | Raw equal | Bound relocations | Equal literals | Other differences |
|---|---:|---:|---:|---:|---:|
| 0x4772530..0x47729e3 | 1203/1203 | 1116 | 22 | 5 | 0 |

Filling each compiler relocation with its #115 destination reproduces the #115 bytes exactly. The FDE instructions and
exception table agree (`check_unwind` on `--rebuild`). The three default limits (0.02, 0.5, 0.25) and both format
templates are compared by value. Both action entries of the capture's table at 0x64965c8 name this function.

## What changed

[locks.rs](source/locks.rs) differs from the earlier probe in two ways, and each has a rejected control in
[records.json](records.json):

- the two limit lookups go through one helper that matches `Option<Limits>` and then falls back to the default. With the
  lookup written in line the function has 1,209 bytes.
- the observer constructor takes `(mode, threshold, name)`. With `(mode, name, threshold)` the size is equal but the bytes
  are not. This is evidence for the parameter order of 0x1548bb0.

A third control swaps the read and write defaults, and is rejected by the literal check.

## Assumptions and limits

- [base.rs](source/base.rs) and [observer.rs](source/observer.rs) are stand-ins. The observer has only its size, the
  secondary threshold at +0x0 and the sampling byte at +0x25c; its constructor body is a placeholder. No callee is
  credited here, 0x1548bb0 included.
- Type and function names are descriptive.
- 16 codegen units with linker-plugin ThinLTO give this body. The node's own partition is not established by that.
- `src/net-utils` (`rw_lock/profiles.rs`, `ip_semaphore/observer.rs`) is unchanged.

## Reproduce

    python3 -B research/work-items/RE-006-i3911-transport-dec24-rw-action-factory/verify.py --self-test --rebuild

The rebuild uses `rustc` only (no crates, no `Cargo.lock`), twice, each with an empty `CARGO_HOME`, plus the source
controls. Output: [offline.log](offline.log).

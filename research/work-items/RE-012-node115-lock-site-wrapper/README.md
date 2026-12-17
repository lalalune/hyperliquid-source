# RE-012 | Is the IP admission wrapper at 0x4774c50 a LockId::track instance?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Scope: the 603-byte FDE `0x4774c50..0x4774eab` that the global-then-per-IP
acquisition `0x4770f40` calls, and its call into the timed attempt
`0x47849c0`. It changes `LockSite::run`, the timed attempt receiver and
`on_rayon_worker` in `src/net-utils/src/ip_semaphore.rs`. The earlier
[diagnostics](../RE-012-node115-admission-diagnostics/README.md) packet kept a
103-byte rebuild for this FDE as an extent mismatch.

## Observations

* Arguments: RDI a 16-byte result, RSI the lock identity (flag byte at +0x20),
  RDX a pointer to three pointers (registry, address, call site), ECX the
  skip flag and R8 a `Location` (file, length, line) from `#[track_caller]`.
* A clear flag at +0x20 jumps straight to the timed attempt (`0x4774e22`).
* Otherwise it calls `0x476a390` with the HELD key `0x64965f8`, the identity
  and the location, and keeps the returned guard at rsp+0x28.
* A set skip flag, or a zero WORKER_THREAD_STATE (fs:-0x488), skips the
  worker check. Otherwise it clones the held stack through `0x476a290`,
  reads `Timespec::now` (`0x5c842e0`, clock 1) and calls the occurrence
  counter `0x1563d10` with file and line. On `Some(n)` it prints
  `[error] {} @@ [self: {:?}] @ [stack: {:?}] n_occurrences={}`
  (`0x432670`) with `unexpected rayon thread index` (`0x7e15c1`) through
  `0x4769f70`, `0x476a0f0`, `0x476a170`, `0x1689420` and `__eprint`
  `0x5c9b900`, then frees the 56-byte stack rows.
* Both paths call `0x47849c0` with RSI = registry+0x70, RDX = registry,
  RCX = address, R8 = a stack copy of the 24-byte call site and R9 = 1.
  The tracked path then drops the guard through `0x4787f20`.
* The caller `0x4770f40` calls `0x4774c50` directly (call field at +168).

## Inferences

* The body is `LockId::track` (node115-base) instantiated with the
  acquisition closure, the caller's skip flag and a Rayon worker predicate,
  i.e. `LockId::worker_scope`. `LockSite::run` is inlined into the
  acquisition; it no longer exists as a separate function.
* The timed attempt is a method of the profile block (pool +0x78): its
  receiver is registry+0x70 and the registry is a separate argument.
* `on_rayon_worker` must be `#[inline]` so the worker TLS read is
  inlined into the instance's codegen unit (otherwise an accessor call
  replaces the initial-exec load, 602 bytes).

## Comparison

[check.py](check.py) reuses the [constructor](../RE-012-node115-ip-semaphore-constructor/README.md)
checker for ELF authentication, objects and GOT resolution. It masks only
the four-byte relocation fields; the GOTTPOFF site is accepted only as the
named `gottpoff-ie-le` relaxation with thread-pointer offset -0x488 on
rayon-core WORKER_THREAD_STATE. Every call and table field binds exactly to
the addresses above.

| FDE start | Purpose | Bytes | Raw equal | Non-relocation equal | Result |
|---|---|---:|---:|---:|---|
| 0x4774c50 | LockId::track instance | 603 / 603 | 520 | 512 / 512 | relocation-qualified |

The earlier residual (two exchanged instruction pairs at offsets 403 and
473, where #115 emits `lea rsi,[rdx+0x70]` before `mov rax,[r14+0x10]`)
is gone. The source shape that closes it, in the constructor packet's
[ip_semaphore.rs](../RE-012-node115-ip-semaphore-constructor/net-utils/src/ip_semaphore.rs):

* `LockSite::run` takes registry, address and call site separately. It
  binds `let lock = &self.0;` first, then builds the `Request`, then calls
  `lock.worker_scope(..)`.
* The closure reaches the request through one pointer
  (`let r = &request;`), so its loads follow use order: registry, address,
  profile (registry +0x70), then the call-site pointer.

Two constraints decide this shape (see the variant table in
[offline.log](offline.log)):

* With the closure capturing the request fields by value (the earlier
  form, or any `move` closure), the closure environment is passed as a
  24-byte aggregate. Its three loads are emitted before the profile address,
  which gives the old residual.
* With the closure holding `&request` but the `Request` built by the
  caller (`req7`, `inrun_req7`), the wrapper matches but the caller
  `0x4770f40` regresses: the request stores precede `add rsi,0x50` (the
  lock identity), while #115 computes the lock identity first. Binding the
  lock before the request is built inside `run` (`inrun_lockfirst`) fixes
  both.

The checker now requires a relocation-qualified body. A fresh build also
leaves the constructor packet's records and `rebuilt.hex` and the timed
attempt's records byte-identical. The acquisition `0x4770f40` stays
relocation-qualified and binds the `track` instance at +168.

## Unknowns and gaps

* The constructor `0x47710e0` keeps its separate stack-slot residual.
* Whether #115 spells `run` with three arguments or with an equivalent
  request built inside it cannot be told apart from these bytes. Only the
  evaluation order is fixed by the comparison.
* Relocation identity and whole-ELF equivalence remain open.

## Reproduce

Rust 1.95.0 (59807616e, LLVM 22.1.2), cached crates, GNU objdump for review.

```bash
sh research/work-items/RE-012-node115-ip-semaphore-constructor/build.sh work/transport115/ctor
python3 research/work-items/RE-012-node115-lock-site-wrapper/check.py work/transport115/ctor
```

# RE-012 | What does the IpSemaphore constructor at 0x47710e0 build?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Scope: the constructor FDE `0x47710e0..0x477165a`, its compute-observer
closure, the closure drop and shim, and the two registry drops it calls on
unwind. It changes `src/net-utils/src/ip_semaphore.rs` and its tests. The
earlier [admission](../RE-012-node115-ip-admission/README.md) and
[diagnostics](../RE-012-node115-admission-diagnostics/README.md) packets keep
their original negative results for this constructor (689 and 902 bytes).

## Observations

* `0x47710e0` returns the pool by value: RDI is a 0x320-byte result, RSI the
  global capacity (rejected when any of the top three bits are set), RDX the
  per-IP limit and RCX:R8 the name as a `&str`. The callers at `0x2afa224`,
  `0x5a5e3a2` and `0x5a5e3c6` reach it through slot `0x64e7520`.
* Before any formatting it allocates the 56-byte semaphore Arc and lays out
  the registry: empty compact map, limit, 60.0 and an absent date.
* `{}_ip_semaphore` (`0x43be6f`, argument adapter `0x47735c0`) is formatted
  through `0x141e3a0` into a temporary and then moved. A clone of it goes to
  `LockId::new` `0x154c700` with Location `0x6496560`
  (`net_utils/src/ip_semaphore.rs` 28:35).
* `profiled_mutex/{}/acquire_all` (`0x438af2`, String adapter `0x476f480`)
  names an observer created by `0x1548bb0` with mode 0 and threshold 1.0
  (`0x4592b0`). The caller then stores `Some(0.8)` at +0/+8 and 1 at +0x25c.
  The 0x260-byte result is copied once to a second frame slot that the
  unwind path drops while the next allocation runs.
* A 24-byte box takes the name String. Vtable `0x6496578` gives drop
  `0x4770550`, size 0x18, align 8, `call_once` shim `0x476fee0` and the same
  body `0x4771660` for `call_mut` and `call`. The body formats
  `profiled_mutex/{}/compute/{}` (`0x44c834`) with the captured name and its
  String argument, creates an observer with threshold 1.0, stores `Some(0.5)`
  and the +0x25c flag, then frees the formatted name and the argument.
* After the box the observer is copied behind a zero mutex byte. A 32-byte
  constant at `0x64965a8` (control pointer `0x450150`, three zero words) is an
  empty hash table behind a second zero mutex byte. The profiling flag at
  +0x318 is set to 1. The `acquire_all` name is freed only after all moves.
* Pool layout: +0 Arc, +8 `Mutex<Registry>` (0x48), +0x50 lock identity
  (0x28), +0x78 boxed closure, +0x88 `Mutex<observer>` (0x268),
  +0x2f0 `Mutex<table>` (0x28), +0x318 flag. The timed attempt reaches the
  flag as +0x2a0 from pool +0x78, which is the start of this profile block.

## Inferences

* The block at pool +8 is a profiled mutex: the registry mutex, its lock
  identity, a factory for `compute/{action}` observers, the `acquire_all`
  observer and a map for the created compute observers. This mirrors the
  `profiled_rw_lock` rules in [lock profiles](../RE-012-node115-lock-profiles/README.md).
* Name storage: no separate copy of the formatted name exists in the pool.
  The old `metric_name` accessor had no #115 basis and is removed.
* Source shape. Each choice below was needed for the measured frame and
  instruction stream; none is proven to be the original text:
  `Pool::new(global, per_ip, &str)` without inlining; `PerIp::new(registry,
  name: impl Into<String>)` (the `into` move explains the format copy);
  `LockSite::new` without a forced inline; the observer built as
  `create(..).with_alert(..)` with a by-value builder; `Profile::new(acquire,
  compute)` so the box is allocated before the observer is wrapped.
* The hash table has a zero-sized hasher. Its type is not established here;
  the rebuild uses `BuildHasherDefault<DefaultHasher>`.

## Comparison

[check.py](check.py) authenticates the ELF, selects complete STT_FUNC bodies
from the rebuilt objects and masks only their four-byte relocation fields.
Every masked field is resolved on the target side, through GOT slots where
needed, and one rebuilt symbol must bind to one target everywhere (27 bound
symbols). Anchors are checked exactly: `0x1548bb0`, `0x154c700`, `0x141e3a0`,
`0x4771660`, `0x4770650`, `0x4770730`, the allocator and `_Unwind_Resume`.
[records.json](records.json) keeps target bytes, masks, bindings and metrics.
[rebuilt.hex](rebuilt.hex) holds the bodies in record order.

| FDE start | Purpose | Bytes | Raw equal | Result |
|---|---|---:|---:|---|
| 0x47710e0 | Pool constructor | 1,402 | 1,244 | relocation-qualified |
| 0x4771660 | compute closure body | 239 | 199 | relocation-qualified |
| 0x476fee0 | closure `call_once` shim | 99 | 85 | relocation-qualified |
| 0x4770550 | closure capture drop | 21 | 17 | relocation-qualified, already credited elsewhere |
| 0x4770730 | Registry drop | 109 | 89 | relocation-qualified |
| 0x47702e0 | `Mutex<Registry>` drop | 112 | 93 | relocation-qualified |
| 0x4770f40 | acquisition (regression) | 409 | 363 | relocation-qualified, unchanged |
| 0x4770650 | observer drop via comparison layout | 144 | 118 | layout check only, no credit |

The constructor is relocation-qualified: 1,242 of 1,242 non-relocation bytes
are equal (1,244 raw-equal bytes; the 160 relocation bytes are masked and
resolved). Earlier builds had the same extent, frame size (0x868) and
instruction sequence, but 48 bytes differed in 24 RSP displacement fields:
the two 0x260-byte regions at `rsp+0x140` and `rsp+0x3a0` were exchanged.

Observation (#115, 0x47712d7..0x477137b): `create` writes its result to
`rsp+0x3a0`, the caller stores `Some(0.8)` and the +0x25c flag there, copies
it to `rsp+0x140` (the copy the unwind path drops while the closure box is
allocated), and after the box moves the observer into the pool from
`rsp+0x3a0` again. `rsp+0x140` is then reused for a 0x70-byte temporary.
With one `.with_alert(0.8)` step the rebuild moves from the copy instead and
reuses the `create` slot, which exchanges the regions.

Inference: the acquire observer passes through two by-value builder steps.
The snapshot writes `.with_secondary(ACQUIRE_ALERT).alerting_on()`.
[variants.py](variants.py) rebuilds the controls in
[variants.json](variants.json) (validation.txt has the output):
`with_alert` twice and `with_secondary(..).with_alert(..)` give the same
bytes; one `with_alert` step leaves the exchanged regions; the flag before
the secondary (`alerting_on().with_secondary(..)`) changes the store order and
fails the check. The original method names and the second step's purpose
are not established. The compute closure 0x4771660 still uses one
`with_alert(0.5)` step and stays relocation-qualified.

The observer drop matches through the comparison layout in
[observer-layout](observer-layout/src/lib.rs). That crate only fixes the
608-byte stride, drop glue and the two caller-written fields of the
external observer; it is not a reconstruction of `0x1548bb0`.

## Unknowns and gaps

* The original builder methods (two by-value steps are inferred); the hasher type; the
  bodies of `0x1548bb0`, `0x154c700` and the observer drop; the data bytes of
  vtable `0x6496578` and of the rebuilt vtable are not compared.
* No caller of the profile (compute lookups, recording) is reconstructed.
* Relocation identity and whole-ELF equivalence remain open.

## Source snapshot

Merge bc956880c6 (#11149) replaced src/net-utils/src/ip_semaphore.rs with
another worktree's version. That version no longer builds this binary
(IpSemaphore::new became generic) and renames the timed attempt, so the
constructor, lock-site wrapper (RE-012-node115-lock-site-wrapper) and
timed-attempt (RE-012-node115-timed-attempt) packets stopped reproducing.
The packet now compiles net-utils/src/ip_semaphore.rs and
net-utils/src/ip_semaphore/packed.rs, byte copies of those files at
5e598a49ca, the commit that produced records.json and rebuilt.hex. The
remap src/../net-utils=net_utils keeps the embedded path
net_utils/src/ip_semaphore.rs and its length unchanged; line 37 still holds
the per-IP try_acquire call. All three checkers rewrite their records.json
and rebuilt.hex byte-identically from this build (validation.txt).
Reconciling the snapshot with the current src/net-utils module is open.

The snapshot has since changed in two places. The acquire observer uses two
builder steps (see Comparison). Also, LockSite::run takes registry,
address and call site, binds the lock identity first and builds the Request
itself, and its closure holds a reference to the request. This closes the
lock-site wrapper 0x4774c50 (see that packet). A fresh build rewrites this
packet's records.json and rebuilt.hex, and the timed attempt's records,
byte-identically (lock-site wrapper offline.log). PerIp is pub(crate) so the
crate-visible run can name it.

## Reproduce

Rust 1.95.0 (59807616e, LLVM 22.1.2), cached crates, GNU objdump for review.
The comparison crate compiles the shared module with the observer layout.

```bash
sh research/work-items/RE-012-node115-ip-semaphore-constructor/build.sh work/transport115/ctor
python3 research/work-items/RE-012-node115-ip-semaphore-constructor/check.py work/transport115/ctor
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features tokio-permits --lib ip_semaphore
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --lib ip_semaphore
```

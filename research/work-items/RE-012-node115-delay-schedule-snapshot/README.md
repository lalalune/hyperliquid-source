# RE-012 node #115 delay schedule snapshot 0x4fbb630 (partial)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `node-runtime`, issue #3927. Static analysis only: the captured ELF is read as data.

**Status: partial, not raw-equal.** With `verify.py` normalization (call/jump targets and RIP displacements
masked), 206 of 214 target instructions align with a clean-room build. The model is 980 bytes against 976.
The 8 residual hunks all come from one difference: where the flag byte is loaded, and the register
renaming that follows from it. No byte window is registered and no gate changes.

## Observations (offline.log, records.json)

- `0x4fbb630..0x4fbba00` (976 B, one FDE) takes sret `rdi`, a lock object `rsi` and a byte pointer `rdx`.
  Both call sites in `0x4f0fce0` load `rsi`/`rdx` from the two words of one pair.
- It reads `[rdx]` at entry, calls the monotonic clock `0x5c842e0` (`edi=1`), takes the byte lock at `[rsi]`
  (`lock cmpxchg`, slow path slot `0x64e01f8` with `edx=1e9`), reads the clock again and computes
  seconds through `0x5c84210`. A result equal to +inf (`0x459010`) is replaced by 0.0.
- `0x57d2c90(rsi+8, Location 0x649f950)`: the Location is `node/src/connections.rs` (23 B), line 169, col 45.
- When `[rsi+0x60]` is nonzero, it calls slot `0x64e0b18` with an empty fields value (8-byte zero, 4-byte zero,
  2-byte zero), the template `0x43b857` (`{}`), an argument formatted by `0x582a220` over the template
  `0x443c67` ("Last load of FileModTimeTracker failed: {}") with `0x4e395b0`, and Location `0x64b0c18`
  (`base/src/file_mod_time_tracker.rs`, 33 B, line 62, col 13).
- If `[rsi+0x40]` is zero and the entry byte has bit 0 clear, the result is `0x8000000000000001`.
  Otherwise it copies the value at `rsi+0x20`. A first word of `0x8000000000000000` selects the second form.
  That form is empty when `[rsi+0x38]` is zero. Otherwise it unwraps `[rsi+0x28]` (panic Location
  `0x64a3eb8`: `library/alloc/src/collections/btree/map.rs`, line 306, col 46) and calls `0x5219820`.
  The first form calls `0x583f8e0`.
- It unlocks (slot `0x64e0f38` on contention), reads the clock a third time and computes the hold seconds.
  The 0x30-byte (result, wait, hold) tuple is built at `rsp+0x20`. When `[rsi+0x340] == 1` it calls slot
  `0x64e1028` with `edi=50` and ignores the return. The tuple is then moved to `rsp+0x70`, and only the
  first 0x20 bytes are stored to sret.
- Registry lookups (offline.log): `0x583f8e0`, `0x5219820`, `0x4e395b0`, `0x582a220`, `0x4f0fce0` and
  `0x1562120` already have windows. `0x57d2c90` and `0x150b310` have none.

## Inferences

- The function is a non-inlined `compute` method of a profiled parking_lot mutex, monomorphized for one
  closure from `connections.rs`. It has the same shape as the ip_semaphore `timed_acquire` that
  `src/net-utils/src/ip_semaphore.rs` models: measure wait and hold, `finish_sample(allow, draw, timed)`
  with `sample_timing` at `+0x2a0` of a profile at `+0xa0`, and `0x1562120` as `sample_one_in(50)`.
- The closure reloads a tracked file (`TrackedFile::reload_if_changed`, `0x57d2c90`) and reads the value
  with the base crate report "Last load ... failed". It returns `Some(map.clone())` when the config byte
  `enabled` or the caller flag is set. Otherwise it returns `None`, which is the `2^63+1` niche.
- The map is an `L1Map` (`Small(VecDeque)` / `Large(BTreeMap)`). `0x583f8e0` is the VecDeque clone (its
  cap/head/len walk) and `0x5219820` is `clone_subtree` (the map.rs:306 unwrap). The key and value types
  are guessed (`Ipv4Addr`, `u64`, 16-byte elements). These guesses do not change this body.
- Matching needed a separate `timed()` layer that returns the whole tuple. `compute` then destructures it.
  Without that layer the tuple move disappears (146/211, experiments.py).

## Model

`model/` is a cargo workspace (rustc 1.95.0, `-Zshare-generics=no`, thin LTO, 4 CGUs, jemalloc).
- `node` (binary): `connections.rs` (closure, config layout via `repr(C)` padding) and `profiled_mutex.rs`.
- `base`: stand-ins for `L1Map`, `LimitedDisplay`, `TrackedFile` (layout padded to the observed offsets).
- `logs` and `sampler`: out-of-crate stand-ins, so `report` and `sample_one_in` are called through the GOT as in #115.

All names are ours. The stand-in bodies (`reload_if_changed`, `report`, `sample_one_in`, `LimitedDisplay`)
claim nothing about the original code.

## Residual (unknown)

The target loads `[rdx]` once at entry and keeps the byte in `r14`. The model keeps the pointer in `r12` and
loads it just before the reload call. Every other hunk is the resulting `r12`/`r13`/`r14` renaming.
experiments.py records these attempts, none of which closes it: the flag passed by value (204), the flag read
first in the closure (199) and the guard consumed by the closure (142). Removing the `allow` argument changes
nothing (206). Other scratch attempts, not committed as variants, also failed: an outer `#[inline(never)]`
function with `compute` inlined, a closure environment over 16 bytes, `&closure`/`&mut closure`,
1/16/256 CGUs and fat LTO.

## Reproduce

```
bash research/work-items/RE-012-node115-delay-schedule-snapshot/build.sh OUT
python3 -B research/work-items/RE-012-node115-delay-schedule-snapshot/verify.py --model OUT/hl --check
python3 -B research/work-items/RE-012-node115-delay-schedule-snapshot/verify.py --check
python3 -B research/work-items/RE-012-node115-delay-schedule-snapshot/experiments.py OUT2
```

New code is MIT.

# RE-012: node #115 cold-quorum L1 hash check closure (partial)

- Component: `node-runtime` (`node/src/node.rs:1023:21` assert, `node/src/node.rs:1030:22` unwrap).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Status: **partial**. No byte window is registered and no gate changes. The model localizes the remaining difference
  to one cause (below); it does not reproduce the bodies.

## Scope

| Body | Range | Bytes | What it is |
| --- | --- | --- | --- |
| install closure | `0x5444cb0..0x5444f9a` | 746 | `rayon_core::ThreadPool::install` closure with the node closure inlined; called from two `StackJob::execute` bodies (`0x565d042`, `0x5662d10`) |
| in_worker | `0x59ed8f0..0x59edc46` | 854 | `rayon_core::Registry::in_worker` with the same closure inlined (worker-thread fast path) |

Both bodies carry the template `cold quorum l1 hash mismatch: computed={:?} quorum={:?}` (`0x44aed6`) and
`node/src/node.rs` locations 1023:21 and 1030:22 (`0x64aafe0`/`0x64aafc8` and `0x64b8b98`/`0x64b8b80`).

## Observations (from the #115 bytes)

1. The closure environment is three pointers: `&Quorum` (`[rsi]`), `&Chain` (one byte, `[rsi+8]`) and `&State` (`[rsi+0x10]`).
2. `state + 0x450` is passed to a direct call `0x5484670` that returns a 0x80-byte value: two `Vec<u8>` (0x00, 0x18),
   a u64 (0x30), the round copied from `(*l1)+0x28` (0x38), a 32-byte hash (0x40) and a 32-byte value (0x60).
3. The 32-byte hash is compared with `quorum + 0x30` (pcmpeqb/pmovmskb). On mismatch `assert_failed` (GOT `0x64ebc90`)
   gets kind 0 (`Eq`), pointers to stack copies of both hashes, the template and Location 1023:21. Both format arguments
   use one Debug function (`0x564b200` / `0x5a8aed0`, writes `L1Hash(`).
4. `0x38d2920` (direct call; serializes its `&` argument, then SHA-256 with IV `0x6a09e667`) gets a stack struct with
   the round at +0 and `quorum.hash` at +8.
5. Two GOT calls (`0x64e0ad0 -> 0x1506e40`, `0x64e0af0 -> 0x1507680`) take the chain byte, the slices
   `quorum.{0x08,0x10}` and `quorum.{0x20,0x28}`, and the 32-byte digest by pointer (the first call gets a copy). A zero
   result stores byte `0x3d` and calls the `Result::unwrap` failure path with Location 1030:22. The error drop glue
   `0x56309c0` decodes the tag as `tag - 0x2e` (20 outer variants, variant 3 holds an inner enum with tags `0..0x2d`),
   so `0x3d` is outer variant 15.
6. A `LazyLock` at `0x64f01c0` (Once state at `+0x18`, init `0x1568de0`) is forced and its value is not read.
7. The result is a 0x58-byte struct: both vectors, the u64 and the trailing 32-byte value. Unwind frees call
   `sdallocx(ptr, size, 0)` through GOT `0x64df4a0`, so the global allocator is jemalloc (tikv-jemallocator in the model).

## Model (`model/`, MIT, clean-room)

`node::cold_check` calls `pool.install(move || { ... })` with vendored `rayon-core 1.12.1`. The closure destructures
`Computed`, copies `quorum.hash`, runs `assert_eq!` with the inline-captured template, builds `MsgIn { round, hash }`,
calls `check(..).unwrap()` and `LazyLock::force(&ENV)`, and returns `Out { v1, v2, x, h2 }`. All callees, `State`,
`Quorum`, the error enums and the `LazyLock` are stand-ins: they reproduce layouts and call forms, not upstream code.
The layout stand-ins are `repr(C)` on `State` (keeps `l1` at +0x450) and `MsgIn` (keeps the round before the hash),
and `repr(u8)` on the inner error enum (byte tag `0x3d`). Every crate resolves from vendored copies under `src/`
(`model/Cargo.lock` has no registry sources).

## Result (`records.json`, `offline.log`)

| Body | Target insns | Model insns | Aligned equal (normalized) | Residual hunks | Raw equal |
| --- | --- | --- | --- | --- | --- |
| install closure | 152 | 152 | 126 | 18 | no (752 vs 746 bytes) |
| in_worker | 175 | 175 | 148 | 19 | no (860 vs 854 bytes) |

Normalization masks RIP displacements and direct branch/call targets only. Four mutation controls are rejected.

## Remaining difference (one localized cause)

In #115, `quorum.hash` is loaded once into `xmm2/xmm3` (movdqu), stored to the stack copy at `rsp+0x120`, and compared
from the registers. The model stores the copy (`rsp+0xa0`) and compares it again from memory. The extra loads change
the X86 frame-object density order, so the stack slots move (hash copy `0x120` vs `0x100`, digest `0x100` vs `0xe0`,
quorum copy `0xa0` vs `0x120`, and the spilled `Out` pieces). These moves account for most of the 18/19 hunks. The
others are a one-instruction schedule difference (the chain-byte load) and the store order of `MsgIn`.

Logged in `offline.log` (`experiments.py`):
- comparing against `quorum.hash` in place aligns more instructions (132/154) but removes the stack copy (frame
  `0x128`, target `0x148`), so the target compares against a copy;
- whole `Computed` instead of destructuring: 47/63; System allocator: 94/113; `io::Error` in the error enum
  (unwinding drop, extra terminate pad): 126/128; default layouts for `State`/`MsgIn`/inner enum: lower;
- a manual non-inline `PartialEq` for `L1Hash`: no change.
Unlogged scratch variants (no change, not evidence): `.clone()`, non-`Copy` hash, `[u64; 4]` or `align(8)` hash, a
helper fn inlined into the closure, swapped struct-literal order.

## Unknowns

- The source idiom that makes LLVM keep the quorum hash in registers for the compare.
- Real names and types of the stand-ins (`compute`, `make_msg`, the verify functions, the error enums, the `LazyLock`).
- Why the hashed struct keeps the round first (fixed layout, a niche-carrying field, or an unsized generic tail).

## Reproduce

```
bash research/work-items/RE-012-node115-cold-quorum-closure/build.sh OUT
python3 -B research/work-items/RE-012-node115-cold-quorum-closure/verify.py --model OUT/hl --check
python3 -B research/work-items/RE-012-node115-cold-quorum-closure/verify.py --check
python3 -B research/work-items/RE-012-node115-cold-quorum-closure/experiments.py OUTDIR
```
The captured ELF is read as data only; nothing from it is executed.

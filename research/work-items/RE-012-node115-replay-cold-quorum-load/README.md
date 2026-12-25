# RE-012: node #115 replay_deploy_cold_quorum load 0x5a6d760 (partial)

- Component: `node-runtime` (`node/src/node.rs:1012:9` track_caller read, `node/src/node.rs:1013:14` unwrap).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Status: **partial**. The model has the target length (970 bytes, 184 instructions) but is not byte-equal: one
  instruction is scheduled differently (below). No byte window is registered and no gate changes.

## Scope

| Body | Range | Bytes |
| --- | --- | --- |
| replay cold-quorum load | `0x5a6d760..0x5a6db2a` | 970 |

## Observations (from the #115 bytes)

1. Arguments: sret `rdi`, a `bool` in `sil` (spilled to `rsp+0xf`, passed by reference), a `u64` height `n` in `rdx`
   (spilled, formatted), a context pointer in `rcx`.
2. A lazily initialised static (GOT `0x64e0918`, Once state at `+0x50`) is forced; its `String` field at `+0x18`
   (formatted with the local `String` Display `0x59dbfb0`) and `n` (u64 Display through the GOT) fill the rustc 1.95
   format template at `0x43bf07` (`/hyperliquid_data/replay_deploy_cold_quorum/` ... `.json`), built by
   `format_inner` (GOT).
3. Direct call `0x50db0f0(sret, path_ptr, path_len, &Location 1012:9)` returns `Result<Option<T>>` with `T` 0x50 bytes;
   word 0 `0x8000000000000001` is `Err`, `0x8000000000000000` is `None`. `Err` goes to `unwrap_failed`
   (Location 1013:14). The path `String` is freed **before** the `None` test, once, on both arms.
4. `0x5647da0(sret, ctx, &cfg, &flag, "initial_nv_stream_greeting_src", 0x1e)` (direct) returns 0x58 bytes:
   0x18 bytes (`a`), 0x20 bytes returned to the caller (`b`; its word 0 carries the `None` niche of the result) and
   0x20 bytes (`c`).
5. The `Arc` payload is built as a whole `ArcInner` on the stack (`rsp+0xc0`: counts 1, 1, then data) and copied
   with one `memcpy(heap, stack, 0xb0)` after `__rust_alloc(0xb0, 8)`. Data layout: `a` at +0x00,
   `0x8000000000000001` at +0x18, the config at +0x20, `c` at +0x70, an 8-byte slot at +0x90 that is never written
   on this path, `n` at +0x98.
6. Drop glue `0x5a50710` (called from the alloc-failure pad with the data pointer) explains that layout: a negative
   word 0 means nothing to drop (an outer `Option`-like niche); the word at +0x18 is a niche-encoded enum whose
   variant 0 (`0x8000000000000001`) owns two `Vec`s of 0x48-byte elements at +0x20/+0x38 (the config), the dataful
   variant 1 is dropped by `0x5a5c000`, and variants 2.. own a `Box` of 0x1830 bytes at +0x20.
7. Drop glue `0x5a4fc10` (called from the `0x5647da0` unwind pad on `rsp+0x18`) frees exactly those two `Vec`s, so
   the 0x50-byte config is two `Vec`s of 0x48-byte items followed by 0x20 bytes without drop.

## Model (`model/`, MIT, clean-room)

`node::node::load_replay_cold_quorum` writes the load as

    let cfg: Option<ColdQuorum> = read_json_opt(&format!(..., STATIC_CONFIG.cham_dir, n)).unwrap();
    let cfg = cfg?;
    let Parts { a, b, c } = make_parts(ctx, &cfg, &flag, "initial_nv_stream_greeting_src");
    let inner = Inner { a, kind: Kind::Replay { cfg, c, spare: MaybeUninit::uninit(), n } };
    Some((b, Arc::new(Some(inner))))

`global_constants::STATIC_CONFIG` is the repo reconstructed crate (`src/global-constants`). Every other type and
callee is a stand-in that reproduces the layout and call form from the observations, not upstream code:
`read_json_opt` (generic, `#[track_caller]`, two callers), `make_parts` (can unwind, two callers), `ColdQuorum`,
`Kind` (three variants in the niche order of observation 6), `LivePayload` (its drop can unwind; `drop_live` gives its
drop glue a second caller, a build device, not a claim about the node) and `spare` for the unknown slot at +0x90. Allocator: tikv-jemallocator. Build flags: `RUSTC_BOOTSTRAP=1 RUSTFLAGS=-Zshare-generics=no`,
rustc 1.95.0, thin LTO, 4 CGUs. Every crate resolves from vendored copies under `src/` (`model/Cargo.lock` has no
registry sources).

## Result (`records.json`, `offline.log`)

| Body | Target insns | Model insns | Aligned equal (normalized) | Residual hunks | Raw equal |
| --- | --- | --- | --- | --- | --- |
| replay cold-quorum load | 184 | 184 | 183 | 2 | no (970 vs 970 bytes, one instruction moved) |

Normalization masks RIP displacements and direct branch/call targets only; stack offsets, registers and immediates
are compared. Four mutation controls are rejected. `experiments.py` rebuilds one-change variants; their numbers are
in `offline.log`.

## Remaining difference (localized)

1. **Alloc-failure pad drop glue: closed.** #115 inlines `drop_in_place::<ArcInner<_>>` into the pad and calls the
   payload glue `0x5a50710` with `rsp+0xd0`; the `Live` variant is dropped by a separate function (`0x5a5c000`, a tail
   jump from `0x5a50710`). The earlier model inlined the `LivePayload` glue (one caller) into the `Kind` glue, so the
   `ArcInner` glue stayed outlined and the pad called it with `rsp+0xc0`. A second never-inlined user of that glue
   (`drop_live`) keeps it outlined, and the pad now matches. The experiment "LivePayload drop with one caller" in
   `offline.log` restores the old form.
2. **Scheduling of the `n` reload (open).** #115 reloads `n` from `rsp+0x10` between the copy of `c` and the copy of
   the config into the `ArcInner`; the model reloads it after the config copy. This is the only instruction that
   differs (2 hunks: one deletion, one insertion). Without effect in scratch builds (not logged): building the variant
   before `Inner`, `n` first in the variant literal, the whole expression in the return value, `Arc::new` or `Some`
   first, `c`/`spare`/`n` in a nested struct. Declaring `n` before the config moves `n` to data+0x90 (wrong layout);
   a tuple variant with a struct payload grows the body to 1,082 bytes; `Option<NonZeroU64>` for `spare` adds a store.

## Unknowns

- The real names and types of `a`, `b`, `c`, the config, the enum and its other variants, and the unwritten slot at
  data+0x90.
- The callees `0x50db0f0` and `0x5647da0` are not reconstructed here.

## Reproduce

    bash build.sh OUT
    python3 -B verify.py --model OUT/hl --check   (same length and instructions; RIP displacements depend on the path)
    python3 -B verify.py --check
    python3 -B experiments.py OUTDIR

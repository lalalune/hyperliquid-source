# RE-007: does the node #115 spot keyed refresh `0x3bfa110` rebuild from independent Rust?

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none for the reconstructed function; public
  crates `indexmap 2.7.1` (feature `rayon`), `rayon 1.10.0`, `rayon-core 1.12.1`
  and `tikv-jemallocator 0.6.0` (MIT/Apache-2.0) are dependencies. The rayon
  versions are the `rayon-1.10.0` / `rayon-core-1.12.1` registry paths embedded
  in the #115 binary; indexmap 2.7.1 and jemalloc are already bound to #115 by
  the vendor census and the ThinLTO packets.
- Claim status: observation (bytes, offsets, call targets, GOT references, the
  B-tree node layout of the callee `0x390e190`); inference (function, type and
  field names; the source shape `par_values_mut().for_each`)
- Scope included: the complete FDE `0x3bfa110..0x3bfa26e` (350 B)
- Scope excluded: its callees (`0x3ceb880`, `0x390e190`, `0x3ddbb40`, sdallocx),
  its 3 indirect callers, the per-user work inside the rayon bridge, the
  meaning of the u32 argument and of the 16-byte map values

## Reproduce

Linux x86-64, repository root, the captured node is never run.

```
python3 research/work-items/RE-007-node115-risk-spot-keyed-refresh/verify.py
python3 research/work-items/RE-007-node115-risk-spot-keyed-refresh/verify.py --rebuild
python3 -m pytest -q tests/test_risk_spot_keyed_refresh_115.py
```

The first command needs only Python. `--rebuild` needs
`rustc 1.95.0 (59807616e 2026-04-14)` through `rustup` and the crates pinned in
`src/node115-risk-spot-keyed-refresh/Cargo.lock` (one `cargo fetch` from
crates.io; no Hyperliquid networking). It runs
`RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked --bin recon`
with the release profile `opt-level=3`, `overflow-checks=true`, `lto="thin"`
and default codegen units, and reads the function and its relocations from the
post-ThinLTO `recon-*.recon.*-cgu.*.rcgu.o` objects. `comparison.txt` is
derived from `records.json`; `target-disassembly.txt` is the Intel-syntax
capstone listing of the target extent.

## Evidence (node #115, static)

Signature `(self, key: u32)`, no return value:

1. `key` is spilled to the stack; `0x3ceb880(out, &self.+0x4d0, &key)` returns a
   32-byte value (the rebuilt map; `0x3ceb880` is 1572 B with 2 direct callers,
   `0x3bfa13e` and `0x44732d1`).
2. The old value at `+0x4d0` is dropped after that call: first word
   `i64::MIN` selects the B-tree form (root `+0x4d8`, height `+0x4e0`, length
   `+0x4e8`), drained by a loop over `IntoIter::dying_next` (`0x390e190`, 81
   direct callers); any other non-zero first word is a capacity freed with
   `sdallocx(ptr, cap * 24, 0)` through GOT `0x64df4a0` (RELATIVE `0x635de30`).
   This is a `VecDeque<(K, V)>` / `BTreeMap<K, V>` enum with a capacity niche,
   the same two-form map shape as `src/node115-risk-spot-hold-reserve`.
3. The B-tree leaf node in `0x390e190` has `parent` at `+0xb0`, `parent_idx`
   `+0xe4`, `len` `+0xe6`, node size `0xe8`: 11 x 16 B plus 11 x 4 B, so one of
   K/V is 4 bytes and the other 16 bytes; with the 24-byte small-form element
   this fits `(u32, 16-byte value)`. Which one is the key is inference.
4. The new map is stored to `+0x4d0` (two 16-byte moves; an unwind path stores
   it and resumes).
5. The user-state entries slice (`+0x378` pointer, `+0x380` length; the
   `IndexMap` at `+0x370` of the registered window `0x3bf4b00`) is passed with a
   consumer `{&closure, &map_op, len}` to `0x3ddbb40`, a rayon
   `bridge::Callback::callback` (it reads the registry thread count at
   `+0x208` and splits by `len / 2`). The closure captures `&key`. A
   `MapConsumer<ForEachConsumer<_>, Bucket::value_mut>` matches indexmap
   2.7.1 `par_values_mut()` (`into_par_iter().map(Bucket::value_mut)`).

Callers: no direct `call`/`jmp`. The only reference is GOT slot `0x64e78c0`,
used by 3 `call [rip+...]` sites (`0x2be2546`, `0x54acdd6`, `0x54b9346`). Near
`0x2be2546` the same u32 is also passed, in a loop, to a function pointer over
consecutive `0x510`-byte objects.

Attribution to `risk`: the same `SpotClearinghouse` user-state map as the
registered risk window `0x3bf4b00`, and the function lies inside the code range
whose panic locations name `l1/src/spot_clearinghouse/*`.

## Implementation and comparison

Rust: `src/node115-risk-spot-keyed-refresh/main.rs`. `#![forbid(unsafe_code)]`.
`rebuild_keyed` and `refresh_user` are call-boundary placeholders, not
reconstructions; `fold_keyed`, `discard_keyed` and `replace_keyed` are
call-graph context only.

| Window | Bytes | Raw-equal | Relocation-field bytes | Other differences |
|---|---:|---:|---:|---:|
| `0x3bfa110` `spot_keyed_refresh` | 350 | 332 | 20 (5 fields) | 0 |

The five masked fields resolve to `0x3ceb880`, GOT `0x64df4a0` (sdallocx),
`0x390e190`, `0x3ddbb40` and `_Unwind_Resume` `0x63f0a50`. `verify.py` requires
one address per built symbol, requires the first four of these targets, and
rejects a flipped body byte, a window shifted by one byte and an unmasked
comparison.

Build-shape findings (inference, retained because they matter for later rebuilds):

- `codegen-units=1` without LTO (as for `0x3bf4b00`) leaves the free as a call
  to `__rust_dealloc`; #115 inlines jemalloc `sdallocx` with flags 0, which
  needs `#[global_allocator] tikv_jemallocator` plus LTO.
- Fat LTO with `codegen-units=1` inlines the single-caller rayon
  `Callback::callback` (220 B body). ThinLTO with default codegen units keeps it
  out of line as in #115 (350 B).
- `rebuild_keyed` must be able to panic. #115 `0x3ceb880` can unwind (`_Unwind_Resume` at `0x3cebe99`), so
  #115 lists the call at `0x3bfa13e` in the exception table of `0x3bfa110`; a placeholder that only calls
  `black_box` is inferred `nounwind` and loses that row. With one `if black_box(false) { panic!() }` the whole
  unwind record is equal (#11364, `research/work-items/RE-002-i11364-callsite-windows`).
- With the B-tree type dropped only here, `dying_next` is inlined into an
  out-of-line `BTreeMap::drop` (214 B body). A second `dying_next` user (a
  consuming `into_iter`, as the 81 #115 callers imply) keeps `dying_next` out of
  line and inlines the drain loop as in #115.

Negative results and unknowns:

- The u32 argument, the map value type and the per-user work are unknown; the
  placeholder `[u64; 2]` value only fixes size and alignment.
- `par_iter_mut()` (map function `Bucket::ref_mut`) would pass an equally
  zero-sized map function; it was not built, and which one the source used is
  not established.

## Offline rebuild (RR-03, #3929)

All 15 crates.io packages come from trees in the repository, at the versions already locked. The first import of
`cc` 1.14.0 lacked `src/target/` because the root `.gitignore` excludes `target/`, so a clean checkout failed with
13 errors in `cc`. The four missing files were restored from the published archive
(SHA-256 `e2c83b047f9bcb5587644e37662f4d130495e397921920a78a9f7508bb9f9fc9`, the checksum previously locked). With
an empty `CARGO_HOME`, `verify.py --rebuild` now reports `rebuild identical`.

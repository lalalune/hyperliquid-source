RE-008-i3928-try-process-collect-115
====================================

Four complete node #115 functions are instances of `core::iter::adapters::try_process`, the std
helper behind `iter.collect::<Result<Vec<T>, E>>()`. A rustc 1.95.0 rebuild of `probe.rs`
reproduces every byte outside relocation fields, and every relocation resolves to the same #115
destination (output in `offline.log`). These are rust-core bodies: they are registered with
`dependency: rust-core` in `research/byte-windows/dep-rust-core-try-process.json` and are not
first-party credit. The part list had labelled them by a neighbouring `drop_in_place<DequeOrMap>`
window; that label was wrong.

| start | end | bytes | raw equal | outside relocations | element (stand-in) | component | owner basis |
|---|---|---:|---:|---:|---|---|---|
| 0x3d5bfe0 | 0x3d5c17b | 411 | 371 | 367/367 (11 relocations) | (String, 128-byte payload with drop glue) | foundation | sole caller 0x44c1f87 in 0x44c1cf0, owners.tsv unknown |
| 0x3d5c180 | 0x3d5c2d3 | 339 | 317 | 315/315 (6) | String | exchange | sole caller 0x3be2643 in 0x3be2390, owners.tsv lead exchange |
| 0x3d5c2e0 | 0x3d5c453 | 371 | 348 | 347/347 (6) | (String, String, u64) | dex-registry | callers 0x2c45570 0x55a7c11 0x55a9151, owners.tsv lead dex-registry |
| 0x3d5c460 | 0x3d5c5c7 | 359 | 336 | 335/335 (6) | (String, String) | foundation | sole caller 0x448e0ee in 0x448df70, owners.tsv unknown |

Total 1,480 bytes in 4 newly registered windows (none of the extents was registered before;
`overlaps.py` printed nothing after registration).

Observations
- Each body calls the in-place collect / from_iter helper for its element type, frees the
  collected buffer with `_rjem_sdallocx` on the error path, and drops the residual error through
  the shared out-of-line `drop_in_place::<Result<_, E>>` at 0x3d57b80.
- The error enum: 418 variants, so the Ok niche value is 0x1a2; 112 bytes with 16-byte alignment
  (stand-in `V0([u128; 6])`); a variant holding `Box<dyn Error + Send + Sync>` (its drop can unwind).

Inferences
- The stand-in types reproduce layout and drop behaviour only. They are not the real node types;
  the real E is a large first-party error enum whose variants are not recovered here.

Negative results (`negatives.py`, output in `offline.log`)
- Without the boxed `dyn Error` variant all four bodies differ (three are 6 bytes shorter).
- With `V0` aligned to 8 instead of 16 all four differ.
- Removing the payloads of V2..V39 changes nothing: those payloads are not needed for these bodies.

Unknowns
- Owners of 0x3d5bfe0 and 0x3d5c460: their callers have no direct callers and no owner; the
  0x44c1cf0 caller also calls 0x4525a80 (exchange-led template list check), which is suggestive
  but not proof. They stay under `foundation` until a caller owner is proved.

Reproduce
- `python3 research/work-items/RE-008-i3928-try-process-collect-115/verify.py` (rebuild twice,
  compare, byte/destination/source controls); `--static` rechecks committed bytes only.
- `callers.py` lists direct callers and their owners.tsv rows; `negatives.py` the layout variants.
- Flags: rustc +1.95.0 `--edition=2024 --crate-type=rlib -Copt-level=3 -Coverflow-checks=yes
  -Ccodegen-units=16 -Crelocation-model=pic`; jemalloc global allocator as in probe.rs.

## Registry update (2026-12-22)

The 0x3d5c180 row is no longer registered from this packet: while it waited to be pushed,
node115-l1-annotation-iter-3d5c180 (dep-rust-core-01.json) registered the same extent. The comparison above stays as evidence;
that extent is not credited here, and this packet now registers 3 windows (0x3d5bfe0, 0x3d5c2e0, 0x3d5c460; 1,141 B).

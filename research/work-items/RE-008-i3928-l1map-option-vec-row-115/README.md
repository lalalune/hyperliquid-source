RE-008-i3928-l1map-option-vec-row-115
=====================================

Two complete node #115 functions over one 64-byte row type, `(Address, (Option<Vec<[u64; 2]>>, [u64; 2]))`:

| start | end | bytes | raw equal | outside relocations | body | component | dependency | owner basis |
|---|---|---:|---:|---:|---|---|---|---|
| 0x3c6dac0 | 0x3c6dc3b | 379 | 334 | 327/327 (13 relocations) | L1Map::from_iter (Vec::new + extend form) | risk | - | sole caller 0x3bf2f7b in 0x3bf2be0, owners.tsv proved risk (l1/src/spot_clearinghouse/impl_outcome.rs:555) |
| 0x3d99c40 | 0x3d99e7c | 572 | 564 | 564/564 (2) | Vec::dedup_by (L1Map key-equality closure) | risk | rust-alloc | sole caller 0x3c6db35 in 0x3c6dac0 |

A rustc 1.95.0 rebuild of `probe.rs` reproduces every byte outside relocation fields, and every
relocation resolves to the same #115 destination (`offline.log`). 951 bytes in 2 newly registered
windows (`overlaps.py` printed nothing). 0x3c6dac0 was on the staking-p01 part list (an earlier run
reached 323/327 with a u64 key); 0x3d99c40 was on rust-alloc part lists and falls out of the same probe.

Observations
- dedup_by compares the 20-byte key (16 + 4 bytes, SSE) and, for a dropped row, frees the buffer
  of 16-byte elements at +0x18 when `cap << 1 != 0`, i.e. capacity neither 0 nor the None niche.
- from_iter uses the Vec::new + extend helper of RE-008-i3928-l1map-extend-from-iter-115; its
  cleanup calls two local drop copies and the drop copy of the extend helper unit (records.json bindings).

Inferences
- The value is an Option of a Vec with 16-byte, drop-free elements, followed by 16 drop-free bytes.
  The element and trailing types are stand-ins ([u64; 2]); real names are not recovered.

Negative results (`negatives.py`, output in `offline.log`)
- Without the Option, as (VecDeque<[u64; 2]>, u64) or as (Vec<[u64; 2]>, u64, u64): from_iter
  differs at the same size and dedup_by is 547 bytes.
- With a u64 key: from_iter is 383 bytes and dedup_by 417.

Reproduce
- `python3 research/work-items/RE-008-i3928-l1map-option-vec-row-115/verify.py` (`--static` rechecks
  committed bytes only); `callers.py`; `negatives.py`.
- Flags: rustc +1.95.0 `--edition=2024 --crate-type=rlib -Copt-level=3 -Coverflow-checks=yes
  -Ccodegen-units=16 -Crelocation-model=pic`; jemalloc global allocator as in probe.rs.

## Registry update (2026-12-22)

The 0x3c6dac0 row is no longer registered from this packet: while it waited to be pushed,
node115-foundation-parallel-map-3c6dac0 (fp-foundation.json) registered the same extent. The comparison above stays as evidence;
that extent is not credited here, and this packet now registers only the dedup_by window 0x3d99c40.

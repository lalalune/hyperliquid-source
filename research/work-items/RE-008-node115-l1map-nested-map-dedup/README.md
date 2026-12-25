RE-008-node115-l1map-nested-map-dedup
=====================================

One complete node #115 function, 0x3d9ba40..0x3d9bd62 (802 B), is the `Vec::dedup_by` instance
with the key-equality closure of `L1Map::from_iter` for 56-byte rows. Its only direct caller,
0x3c6e155 in 0x3c6e0e0, is the L1Map::from_par_iter window registered by
[RE-001-parallel-nested-3c6e0e0](../RE-001-parallel-nested-3c6e0e0/README.md) (component
foundation, also the owners.tsv lead; `callers.py`). A rustc 1.95.0 rebuild of `probe.rs`
reproduces every byte outside the 6 relocation fields, and every relocation resolves to the same
node #115 destination (`offline.log`). This is an alloc-crate body: it is registered with
`dependency: rust-alloc` in `research/byte-windows/dep-rust-alloc-l1map-dedup.json`, component by
caller. 1 newly registered window, 802 B (not registered on origin/main; `overlaps.py` printed nothing).

Observations
- The body compares the 20-byte key at +0 of each 56-byte row (16 + 4 bytes), swaps rows, and
  drops the removed row value at +0x18 inline: an L1Map whose deque buffer is freed with element
  size 0x10 (`shl rsi,0x4`, `_rjem_sdallocx` through GOT slot 0x64df4a0) and whose tree is walked
  with BTreeMap IntoIter dying_next 0x3908620 (a registered rust-alloc window).
- Unwind moves the tail with memmove (GOT slot 0x64df568).

Inferences
- The row ([u8; 20], L1Map<u64, u64>) of RE-001-parallel-nested-3c6e0e0 fits; a 16-byte inner entry
  of other Copy types would give the same bytes.
- As in RE-008-node115-l1map-perp-rows-dedup, dying_next for the inner map is out of line in
  node #115, which needs another user of the same BTreeMap IntoIter in the crate (`fn it`).
  Without it the body is 636 B (negative).

Negative results (`negatives.py` and `verify.py`, output in `offline.log`)
- Without `fn it`: 636 B instead of 802 B.
- Inner value u32, `fn it` over BTreeMap<u64, u32>, an extra black_box in the closure: rejected.

Reproduce
- `python3 research/work-items/RE-008-node115-l1map-nested-map-dedup/verify.py` (`--static` rechecks
  committed bytes only); `callers.py`; `negatives.py`; `register.py`.
- Flags: rustc +1.95.0 `--edition=2024 --crate-type=rlib -Copt-level=3 -Coverflow-checks=yes
  -Ccodegen-units=16 -Crelocation-model=pic`.

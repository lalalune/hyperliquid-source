RE-008-node115-l1map-perp-rows-dedup
====================================

One complete node #115 function, 0x3d9a700..0x3d9a9bb (699 B), is the `Vec::dedup_by` instance
with the key-equality closure of `L1Map::from_iter` for 40-byte rows. Its only direct caller,
0x3bcc745 in 0x3bcc710, is the L1Map::from_iter window registered by
[RE-001-perp-rows-3bcc710](../RE-001-perp-rows-3bcc710/README.md) (component foundation;
owners.tsv lists the caller lead as assets, `callers.py`). A rustc 1.95.0 rebuild of `probe.rs`
reproduces every byte outside the 6 relocation fields, and every relocation resolves to the same
node #115 destination (`offline.log`). This is an alloc-crate body: it is registered with
`dependency: rust-alloc` in `research/byte-windows/dep-rust-alloc-l1map-dedup.json`, component by
caller. 1 newly registered window, 699 B (not registered on origin/main; `overlaps.py` printed nothing).

Observations
- The body compares the u64 at +0 of each 40-byte row, swaps rows, and drops the removed row
  value inline: the value is an L1Map; its deque buffer is freed with element size 0x58
  (`imul rsi,rdx,0x58`, `_rjem_sdallocx` through GOT slot 0x64df4a0) and its tree is walked with
  BTreeMap IntoIter dying_next 0x3911880 (a registered rust-alloc window).
- Unwind moves the tail with memmove (GOT slot 0x64df568).

Inferences
- The RE-001-perp-rows-3bcc710 row model (usize, (Vec<Item>, u64)) gives a different dedup_by
  (400 B, 220 diff lines); its from_iter caller does not depend on the value type. The value is
  an L1Map of 0x58-byte Copy entries, modelled here as `L1Map<u64, [u64; 10]>`; key and value
  split inside the 0x58 bytes is not determined by this body.
- In node #115 dying_next for that inner map is out of line (0x3911880). That needs another user of
  the same BTreeMap IntoIter in the crate: `fn it` in probe.rs. Without it the body is 492 B (negative).

Negative results (`negatives.py` and `verify.py`, output in `offline.log`)
- Without `fn it`: 492 B instead of 699 B.
- Inner value `[u64; 9]`, `fn it` over `[u64; 9]`, an extra black_box in the closure: rejected.

Reproduce
- `python3 research/work-items/RE-008-node115-l1map-perp-rows-dedup/verify.py` (`--static` rechecks
  committed bytes only); `callers.py`; `negatives.py`; `register.py`.
- Flags: rustc +1.95.0 `--edition=2024 --crate-type=rlib -Copt-level=3 -Coverflow-checks=yes
  -Ccodegen-units=16 -Crelocation-model=pic`.
- Note: RE-001-perp-rows-3bcc710/build.sh no longer builds on main (it extracts a harness file
  changed later); this packet does not depend on it.

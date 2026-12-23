RE-008-node115-l1map-oracle-dedup
=================================

One complete node #115 function, 0x3d9b0c0..0x3d9b27a (442 B), is the `Vec::dedup_by` instance
with the key-equality closure of `L1Map::from_iter` (`if a.0 == b.0 { swap(a, b); true }`) for
the 56-byte oracle kind rows. Its only direct caller, 0x3bcb70b in 0x3bcb6c0, is the
L1Map::from_iter window registered by [RE-001-oracle-map-3bcb6c0](../RE-001-oracle-map-3bcb6c0/README.md)
(component foundation; owners.tsv lists the caller lead as staking, `callers.py`). That packet
probe already names 0x3d9b0c0 in a comment but did not register it.

`probe.rs` is the file that `RE-001-oracle-map-3bcb6c0/build.sh` generates, committed with a
header and `no_mangle` on the `collect` trigger. A rustc 1.95.0 rlib build reproduces all
442 bytes raw (the body has no relocations; `offline.log`). This is an alloc-crate body: it is
registered with `dependency: rust-alloc` in `research/byte-windows/dep-rust-alloc-l1map-dedup.json`,
component by caller. 1 newly registered window, 442 B (the extent was not registered on
origin/main; `overlaps.py` printed nothing).

Observations
- The body compares the Key tag, then `id`, then `kind` of each 56-byte row, swaps rows, and
  calls nothing: the value (five Options of Copy types) needs no drop.

Inferences
- The Key and Value types are RE-007/RE-001 layout models; this body fixes their size, the key
  comparison order and the absence of drop glue, not their names.

Negative and neutral results (`verify.py`, output in `offline.log`)
- Rejected: the unused `Kind` variant payload changed from OracleKind to u64; an extra black_box
  in the closure.
- Neutral (tried while building the packet, not in `verify.py`): declaring the `Other` fields
  as kind, id instead of id, kind gives the same bytes.

Reproduce
- `python3 research/work-items/RE-008-node115-l1map-oracle-dedup/verify.py` (`--static` rechecks
  committed bytes only); `callers.py`; `register.py` (idempotent registration).
- Flags: rustc +1.95.0 `--edition=2024 --crate-type=rlib -Copt-level=3 -Coverflow-checks=yes
  -Ccodegen-units=16 -Crelocation-model=pic`.

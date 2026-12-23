RE-008-node115-l1map-vote-dedup
===============================

Two complete node #115 functions are `Vec::dedup_by` instances with the key-equality closure of
`L1Map::from_iter` (`if a.0 == b.0 { swap(a, b); true }`, so the later row of equal keys is kept).
Their callers are the two owned vote-tree conversions registered by
[RE-001-vote-map-3bcbb10](../RE-001-vote-map-3bcbb10/README.md) (component foundation).
A rustc 1.95.0 rebuild of `probe.rs` reproduces every byte outside relocation fields, and every
relocation resolves to the same #115 destination (`offline.log`). These are alloc-crate bodies:
they are registered with `dependency: rust-alloc` in
`research/byte-windows/dep-rust-alloc-l1map-dedup.json`, component by caller: both caller windows are registered under foundation (owners.tsv
lists their leads as l1-shared and staking; `callers.py`).

| start | end | bytes | raw equal | outside relocations | row | caller |
|---|---|---:|---:|---:|---|---|
| 0x3d98b40 | 0x3d98e2c | 748 | 732 | 732/732 (4 relocations) | (Key { address: [u8; 20], qty: u64 }, Votes), 96 B | 0x3bcc8c7 in 0x3bcc840 |
| 0x3d9af80 | 0x3d9b0ba | 314 | 298 | 298/298 (4 relocations) | ((), Votes), 64 B | 0x3bcbb97 in 0x3bcbb10 |

`Votes` is the RE-001 stand-in `(L1Map<[u8; 32], [u64; 9]>, L1Map<(), [u64; 9]>)`.
Total 1,062 bytes in 2 newly registered windows (neither extent was registered before; `git fetch`
of origin/main checked and `overlaps.py` printed nothing). 0x3d98b40 was on the orderbook-p02
part list (nearest label "sweep::sweep"; the real owner is the caller, foundation); 0x3d9af80 was
on rust-alloc part lists and falls out of the same probe.

Observations
- 0x3d98b40 compares the u64 at +0 and the 20 bytes at +8 of each 96-byte row (the
  (address, qty) key, laid out qty first), swaps the rows and calls 0x3d88200 on row+0x20.
- 0x3d9af80 has no key compare (unit key: every row after the first is a duplicate) and calls
  0x3d88200 on row+0.
- 0x3d88200 (362 B, already registered by RE-002 as a rust-core window) reads the first L1Map tag
  at +0 and the second at +0x20, frees the deque buffer (0x68-byte elements for the first map) and walks BTreeMap nodes through
  dying_next (0x3909890 / 0x39114d0): it is drop_in_place of the 64-byte value, not of the row.
- Both bodies move the tail with memmove (GOT slot 0x64df568, an imported symbol) on unwind.

Inferences
- RE-001 built the unit key and the (address, qty) key in separate crates (`--cfg empty` /
  `--cfg payload`). Built that way, the 96-byte dedup_by differs: the crate inlines the value drop
  into the row drop glue, and dedup_by calls the glue on row+0 (702 B instead of 748 B,
  `negatives.py`). With both instances in one crate, the value drop has two callers and stays
  out of line, the row glue shrinks to a call and is inlined, and the body matches. So in #115
  both conversions are compiled in one crate, sharing one drop_in_place of the value (0x3d88200).
- The value and key types are layout stand-ins from RE-001; only their layout and drop shape are
  determined by these bodies.

Negative and neutral results (`negatives.py`, output in `offline.log`)
- (address, qty) key built alone: 702 B, differs (negative).
- Unit key built alone: equal (neutral; with a unit key the value is at row+0 either way).
- `verify.py` controls: qty: u32, an extra black_box in the closure and a u8 unit key are rejected.

Reproduce
- `python3 research/work-items/RE-008-node115-l1map-vote-dedup/verify.py` (`--static` rechecks
  committed bytes only); `callers.py`; `negatives.py`; `register.py` (idempotent registration).
- Flags: rustc +1.95.0 `--edition=2024 --crate-type=rlib -Copt-level=3 -Coverflow-checks=yes
  -Ccodegen-units=16 -Crelocation-model=pic`.

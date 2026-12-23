RE-008-i3928-l1map-oracle-rows-from-iter-115
============================================

The complete node #115 function at `0x3bcb6c0..0x3bcb806` (326 bytes) is
`L1Map<Key, Value>::from_iter` in its collect form, over the oracle kind rows that
[RE-007-node115-oracle-kind-rows](../RE-007-node115-oracle-kind-rows/README.md) recovered
(one 56-byte row per `OracleKind`: a 16-byte `Key`, a 40-byte `Value`). A rustc 1.95.0 rebuild
of `probe.rs` reproduces all 294 bytes outside the 8 relocation fields (298 raw equal), and every
relocation resolves to the same #115 destination (`offline.log`).

| start | end | bytes | raw equal | outside relocations | component | owner basis |
|---|---|---:|---:|---:|---|---|
| 0x3bcb6c0 | 0x3bcb806 | 326 | 298 | 294/294 (8 relocations) | dex-registry | sole direct caller 0x38b4285 in 0x38b3f90, owners.tsv lead dex-registry (register_asset) |

One newly registered window (the extent was not registered before; `overlaps.py` printed nothing).
The Vec::from_iter callee 0x3db4e40 is already registered by RE-007 and is not credited here.

Observations
- Calls, in order: Vec::from_iter 0x3db4e40 (the rows), Vec::dedup_by 0x3d9b0c0,
  BTreeMap::from_iter 0x388bf90 (more than 64 rows), VecDeque::shrink_to 0x4564770,
  insertion_sort_shift_left 0x436d300 and driftsort_main through GOT slot 0x64e9278
  (R_X86_64_RELATIVE to 0x36f2c30).
- The caller passes a three-word iterator: a pointer to the id word and two zero indices.

Source
- `L1Map`, `from_iter` and `from_sorted_vec` are the code of
  RE-008-node115-l1map-from-iter-batch-26 unchanged. `OracleKind`, its iterator, `Key` and
  `Value` are the RE-007 harness types, with `Eq, PartialOrd, Ord` derives added so the map can
  sort keys. All names are ours.

Neutral and negative results (`negatives.py`, output in `offline.log`)
- `sort_unstable_by` gives equal bytes but calls ipnsort instead of driftsort_main; the
  verifier binding check (callee driftsort_main, slot 0x64e9278 to 0x36f2c30) rejects it.
- The Vec::new + extend form gives 353 bytes instead of 326.

Unknowns
- The real type names and the Value payload types (see RE-007 Limits). Unwind records are not
  compared here (the bulk unwind run covers registered windows).

Reproduce
- `python3 research/work-items/RE-008-i3928-l1map-oracle-rows-from-iter-115/verify.py`
  (`--static` rechecks committed bytes only); `callers.py`; `negatives.py`.
- Flags: rustc +1.95.0 `--edition=2024 --crate-type=rlib -Copt-level=3 -Coverflow-checks=yes
  -Ccodegen-units=16 -Crelocation-model=pic`; jemalloc global allocator as in probe.rs.

## Registry update (2026-12-22)

The 0x3bcb6c0 row is no longer registered from this packet: while it waited to be pushed,
node115-foundation-kind-collector-3bcb6c0 (fp-foundation.json) registered the same extent. The comparison above stays as evidence;
that extent is not credited here, and this packet now registers no window.

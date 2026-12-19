# RE-009 #3910: does BlockReader::scan return the rows #115 range scan 0x2698000 returns?

- Component ID: storage (EVM archive block reader, `src/node115-db/archive-block/reader.rs`)
- Target release and full SHA-256: hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main 5de5e7f0fb (the model under test is unchanged)
- Claim status: observation (target code run in the offline interpreter); behaviour equivalence over
  the listed vectors only. No byte-identity claim and no window registration.
- Scope included: the range scan 0x2698000..0x26985cc (1,484 B, complete FDE) as target code, with
  its key builders 0x26990d0 / 0x2697f20 / 0x231fef0, pair grow_one 0x5963570 / finish_grow
  0x5963650, the row projection 0x231bc30 and the pair iterator drop 0x28262a0.
  Excluded: the value decoder 0x26985d0 (hooked; its codec is covered by other packets), RocksDB
  itself (hooked as a sorted key list in the emulation; real RocksDB 8.1.1 in the Rust run),
  the async task wrapper 0x2b230d0, and byte identity of 0x2698000 and 0x231bc30.

## Reproduce

```
bash research/work-items/RE-009-i3910-archive-scan/probe.sh [CARGO_TARGET_DIR]   # build + run Rust model, then verify.py
python3 -B research/work-items/RE-009-i3910-archive-scan/verify.py              # static: needs only the pinned binary
```

rustc/cargo 1.95.0, `--offline --locked`; every crate resolves to the vendored path patches copied
from `src/node115-db/archive-block/Cargo.toml` (Cargo.lock has no registry sources) plus
tikv-jemallocator 0.6.0 from `src/node115-risk-spot-keyed-refresh/vendor`. The probe writes a
temporary RocksDB home under `work/` and deletes it. verify.py uses Python 3.12 and the unmodified
shared `tools/x86_115.py`; it takes about 3 s. The node is never executed; no network.
[offline.log](offline.log) is the run.

## Evidence

Call ABI observed at 0x2698000: rdi = sret `Vec<Row>`, rsi = `&BlockReader` (prefix Vec at +0,
`Arc<OwnedDatabase>` at +0x18 whose RocksDB handle is at payload +0x30), rdx = `&Scan`
(+0 limit Option tag read as a byte, +8 limit, +0x10 start, +0x18 end, +0x20 reverse byte).
verify.py asserts these instruction bytes (FACTS) and the eight FDE extents:

| VA | Observation |
| --- | --- |
| 0x2698024 | `ja`: start > end gives an empty Vec (the projection still runs on it) |
| 0x2698040 | Some(limit) with limit == 0 gives an empty Vec |
| 0x2698146 / 0x2698187 | reverse stores stop ordering -1 after `seek_for_prev(high)`; forward stores +1 after `seek(low)` |
| 0x2698244, 0x269825b | key shorter than the prefix, or a different prefix, ends the scan |
| 0x26982ad / 0x26982b1 | `key.cmp(far) == stop` ends the scan (far = low in reverse, high forward) |
| 0x26982f7, 0x2698305 | only an 8-byte suffix is decoded; height = bswap of it |
| 0x2698344 | decoder result word 0 == 2 (Err) is dropped and skipped |
| 0x2698404 / 0x2698409 | after a push, `len >= limit` ends the scan |
| 0x26984c4 | 0x231bc30 moves each 0x3e0-byte row out of its 0x3e8-byte (height, row) pair |

The decoder Err drop arms run for error tags 0 and 1 (nothing), 2 (anyhow-style drop through the
vtable's first slot, hooked and counted) and 3/4 (String freed with sdallocx). Every query checks
that all allocations are freed except the output buffer, that each sized free matches, that
exactly one seek or seek_for_prev targets `prefix || be64(start)` / `prefix || be64(end)`, that the
iterator and read options are destroyed, and that 0x231bc30 shrinks the reused buffer from
cap x 0x3e8 to (cap x 0x3e8 / 0x3e0) x 0x3e0 bytes.

## Implementation and comparison

Store (19 keys): keys under `Ea` and `Ec` around the `Eb` (DbKind::EvmBlocks) range, the bare
prefix, 7-byte and 9-byte suffixes, five undecodable values, heights 0..10, 0x100, 2^64-2 and
2^64-1. Queries: 11 x 11 bounds x 2 directions x 6 limits (None, 0, 1, 2, 3, 5) = 1,452; 726
reverse, 1,210 with a limit, 620 non-empty, 906 decoder errors dropped.

- vectors.tsv: target rows for every query; verify.py requires them equal to a Python reference
  of the rule above and byte-identical to the file.
- rust-scan.tsv: output of probe.rs, which writes the same keys to a real RocksDB (Rpc shard),
  with `fixture::empty_archive(n)` for decodable rows and `0xc1` for undecodable ones, and calls
  `BlockReader::scan`. verify.py requires its store lines to equal STORE and its 1,452 query lines
  to equal vectors.tsv. Result: equal for all 1,452 queries.
- Mutation controls (byte patches of the target, re-run): start == end empty (ja -> jae) 110
  queries differ; reverse stop Greater 318; stop on not-equal 630; 7-byte suffix decoded 620;
  limit off by one (jb -> jbe) 244; decoder Err not skipped 369. All are detected.

Model notes, behaviour-neutral: the model writes the stop test as two comparisons and the limit as
`Some(len) == limit`; the target uses one `Ordering` compare and `len >= limit`. Over these
vectors both agree (len grows by one from 0 and limit 0 never enters the loop).

## Results and limitations

- 0x2698000 + callees: behaviour equal to the Rust model on 1,452 / 1,452 queries; 618 distinct
  target instruction addresses executed.
- Not byte-identical. A side rebuild with point-match.patch (RE-009-node115-point-reader-shape)
  plus a restructured scan (fields destructured first, `Ordering` stop, `len >= limit`, early
  `return Vec::new()`) reached the target frame 0x8d8 and 220 of 326 normalized instructions in
  matching runs, but not the target's `len == 0` suffix arm (0x26982f5/0x2698320, a dead
  Option phi) or its split 8-byte + 0x3d8-byte row move. These changes are not applied to src/.
- 0x231bc30 still differs only in `and/cmp $1/jne` against `test/je` at 0x231bd64; a standalone
  1.95.0 build where the collect is inlined emits the target form, the out-of-line archive build
  does not. Cause unknown.
- No progress gate is requested.

Next question: which source form leaves the empty-suffix Option phi at 0x2698320 (and the split
row move at 0x269838c) under rustc 1.95.0, so that 0x2698000 can be rebuilt byte for byte?

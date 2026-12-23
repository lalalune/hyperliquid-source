# RE-001 #3926 . Drop glue of a record holding an lru 0.16.3 LruCache, 0x2aa1fe0 and 0x2c8dee0 (2 x 422 B)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only; the captured binary is never run and the probe is compiled, never run. No gate change.

## Result

Two complete .text FDEs, one distinct compiled body, equal a rustc 1.95.0 ThinLTO object outside relocation fields
(offline.log): 844 bytes, 689 raw-equal, 20 relocation fields per copy. Two fresh builds reproduce the stored body.
Both are newly registered in research/byte-windows/foundation-lru-record-drop.json as `node115-lru-record-drop-<start>`,
component foundation with dependency `rust-core` (drop glue is core code, as in RE-001-node115-foundation-drop-layouts);
`overlaps.py` printed no overlap. The second copy reuses the same compiled body (its callees are other addresses).

rebuild.py checks for each copy, in #115: the `_Unwind_Resume` call, the four `_rjem_sdallocx` GOT fields (slot RELATIVE
to 0x635de30), and the two overflow-check panic Locations, read through their RELATIVE file slots:
`hashbrown-0.16.1/src/raw/mod.rs` 2676:9 (`self.bucket_mask + 1`) and 225:43 (`buckets + Group::WIDTH`), 7 operand checks
per copy. A flipped byte and a one-byte shift are rejected for each copy (4 negative controls). Direct calls land on FDE starts.

## Observations

- Drop order: LruCache at +0x6b0 (`<LruCache as Drop>::drop` 0x24e7690, already registered as lru 0.16.3, then the inlined
  hashbrown RawTable free of 16-byte buckets with overflow checks; its unwind path calls `RawTableInner::drop_inner_table`
  0x2a349b0 with the allocator at +0x6d0), Vec<u8> at +0x10, a 40-byte field at +0x130 dropped through a GOT slot
  (RELATIVE 0x15516f0), two 680-byte fields at +0x158 and +0x400 (0x2a931a0 / 0x2c820f0), then an optional record at +0x28
  (None when the u32 at +0x128 is 1,000,000,000; table of 48-byte buckets at +0xe0, inner drop at +0x30).
- The unwind path drops the optional record through 0x2ac80c0 / 0x2caaef0; 0x2ac80c0 is the A97 glue already registered by
  RE-001-node115-foundation-drop-layouts, and this probe reuses that A97 layout model.
- Both copies call the same LruCache::drop and drop_inner_table; the 680-byte, optional-record and inner-record glues differ.
  0x2aa1fe0 has 9 direct callers in 0x2a96000..0x2af0000, 0x2c8dee0 has 9 in 0x2c84000..0x2cbb000 (offline.log).

## Inference (layout model, not recovered source)

- src/main.rs `Big { lru: Mutex<LruCache<u64, u64>>, bytes: Vec<u8>, ext: Ext, x1: X, x2: X, opt: Option<A97i>, a: u128 }`.
  Declaration order gives the drop order; rustc's field sort gives the #115 offsets once `a` is 16-byte aligned (first),
  Ext and X carry a small niche, and the LruCache sits behind a niche-hiding cell whose 8-byte header is at +0x6a8
  (a std Mutex fits). `U::drop` is `inline(never)` so the optional record tail-calls a separate glue at +8, as in #115.
- Opaque stand-ins: Ext (extern `xdrop`), X, U. The match shows where a call is made and whether it can unwind, not what
  those types are. Key and value types of the LruCache are unknown (they only affect the out-of-line LruCache::drop).

## Not established

- The real record, its owner component and the types behind the opaque fields; whether the cell is a Mutex or another
  UnsafeCell wrapper with an 8-byte header. Unwind tables are not compared.

## Files

- Cargo.toml, Cargo.lock, src/main.rs, base/ (tikv-jemallocator 0.6.0 entry points, copied from
  RE-001-node115-foundation-drop-layouts/probe/base.rs). vendor/: lru 0.16.3, hashbrown 0.16.1, allocator-api2 0.2.22,
  equivalent 1.0.3 (src, Cargo.toml and licences from crates.io); foldhash 0.2.0 from src/node115-transient-rollback-branches.
- rebuild.py: build, search of unregistered FDEs, operand checks, registration. comparison.json, bodies.bin: stored result.
- offline.log: every command and output behind the numbers above.

## Reproduce

    python3 -B research/work-items/RE-001-node115-lru-record-drop/rebuild.py
    python3 -B research/work-items/RE-001-node115-lru-record-drop/rebuild.py --build work/lb1

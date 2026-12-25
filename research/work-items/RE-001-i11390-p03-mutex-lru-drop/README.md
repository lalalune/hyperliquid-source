# RE-001 #11390 p03 · `drop_in_place::<Mutex<lru::LruCache<K, V>>>` (0x24ae7b0)

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change. Published-crate drop glue
(`dependency: vendored-crates`, `vendored-crates:lru`), not first-party credit.

## Result

One 168-byte function on the rust-core-p03 list, 0x24ae7b0..0x24ae858, equals one compiled body outside its nine
relocation fields: 134 raw-equal bytes (packet.py --verify, [offline.log](offline.log)). It drops a
`std::sync::Mutex` holding an lru 0.16.3 `LruCache` at +8: it calls `<LruCache as Drop>::drop`, then frees the
hashbrown 0.16.1 table of 16-byte entries (with the overflow-checked layout arithmetic); on unwind it frees the table
through `RawTableInner::drop_inner_table`. Registered as one new window in
`research/byte-windows/dep-rust-core-p03.json`; the extent was not registered before (`packet.py --register` asserts
it; `overlaps.py` reports 0 overlaps).

Field resolution (census.json): `LruCache as Drop` 0x24e7690 and `drop_inner_table` 0x2a349b0 are function equal
(both windows are already registered, by RE-002-node115-hashbrown-lru-link and RE-002-node115-hashbrown-wave21-link);
`panic_const_add_overflow` (twice) and `panic_in_cleanup` GOT function equal; `_rjem_sdallocx` and `_Unwind_Resume`
are imports. The two panic-location fields are **not compared** (packet.py prints "plt" for them): in #115 they
point to 0x64459c8 and 0x6445980, records for `z_vendor/hashbrown-0.16.1/src/raw/mod.rs` lines 2676:9 and 225:43,
while this build has the cargo-registry path.

## Observations in #115 (observe.py)

- One rel32 call site, 0x2505b34 (not attributed here); no data slot.

## Inference and unknowns

- Key and value are the stand-ins `Key20` / `Val48` of the RE-002 hb16 harness; this body depends on them only through
  the `LruCache as Drop` callee, which is function equal. Which first-party struct holds the mutex is not established.

## Harness

`harness/` is the hb16 harness of RE-002-node115-indexmap-hashbrown-wave21-census with two changes: the crates are
renamed `lruh` / `lrub` (long names made -Csave-temps truncate the dependency file names, so packet.py missed the
post-LTO objects), and `pin_cache_drop` takes the address of `drop_in_place::<Mutex<Cache>>`, which keeps that drop
out of line (in the original harness it is inlined into `run_all`). Pinning `drop_in_place::<Cache>` instead gives
161 bytes with the table at +0: the +8 offset in #115 is the mutex header.

## Reproduce

```
p=research/work-items/RE-001-i11390-p03-mutex-lru-drop
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/packet.py --packet $p --verify
sh $p/rebuild.sh NEW_DIRECTORY      (needs rustc 1.95.0 and the locked crates in the cargo cache)
python3 -B $p/observe.py
```

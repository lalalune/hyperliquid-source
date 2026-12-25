RE-007 · node #115 B-tree map drop for 16-byte channel-handle values (1 function)
==============================================================================

- Component ID: foundation, standard-library code (rust-alloc dependency), issue 11390 (rust-core part p03).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured binary is never executed.
- Sources: rustc 1.95.0 (59807616e 2026-04-14) standard library (`alloc::collections::btree::map`,
  `<BTreeMap<K, V, A> as Drop>::drop` with `IntoIter::drop` and `drop_key_val` inlined) and tikv-jemallocator 0.6.0,
  locked in probe/txmap/Cargo.lock; own probe types in [probe/txmap/src/main.rs](probe/txmap/src/main.rs).
- Claim status: observation for the byte comparison, element offsets, drop order and callees; inference for the
  stand-in types. Partial, no gate change.

Registered (270 bytes, 235 raw-equal)
-------------------------------------

| Address | Bytes | Probe function |
|---|---|---|
| 0x24758e0 | 270 | `<BTreeMap<[u64; 3], Tx> as Drop>::drop` (16 codegen units, `build.sh`) |

`offline.log` holds the build, an independent rebuild and the offline check: 0 differences outside 9 relocation
fields; 11 one-bit and 1 one-byte-shift controls rejected. Every relocation field reaches the node destination:
`dying_next` twice to the registered 0x2445700 (same function name), stand-ins named after 0x2cdacc0 and 0x5a8bd00
(through the GOT slot 0x64e5b80), and equal bytes for the DropGuard glue 0x2434bc0 (already registered by
RE-001-i3929-cursor-index-release, not credited here), `_Unwind_Resume` and `panic_in_cleanup`.

Observations (from the #115 bytes)
---------------------------------

- The function builds the B-tree `IntoIter` on the stack from root, height and length at +0/+8/+0x10 and loops on
  `dying_next` (0x2445700). Each value is at leaf + 16 * index: 0x2cdacc0 is called on it, then the strong count at
  +0 is released with `lock decq` and, at zero, 0x5a8bd00 is called through the GOT. Keys need no drop.
- If 0x2cdacc0 unwinds, the value's count is still released, then the DropGuard glue 0x2434bc0 continues the walk.
- The only direct caller is 0x24ac530 in 0x24ac510 (registered by RE-001-i11390-p03-l1map-tx-set-drop as the drop of
  a record with `L1Map<24-byte key, Tx>`; this function is its large-form drop).

Inferences
----------

- The values are 16-byte handles: an `Arc` at +0 plus a word, with their own `Drop` (0x2cdacc0, registered as tokio
  1.53.1 `<chan::Tx<T, S> as Drop>::drop`). The probe releases the count with the code of `Arc::drop` (fetch_sub
  Release, fence Acquire) and an extern `drop_slow` stand-in, so the call goes through the GOT as in the node; key
  and value types are layout equivalents, not recovered names.
- Build device: no other consumer of the map's `IntoIter` in the probe. With a second consumer
  (`into_iter().collect()`), `IntoIter::drop` stayed out of line in scratch builds at 1, 2, 3, 4, 6 and 16 units
  (not logged here; a negative result, not a claim).

Reproduce
---------

    research/work-items/RE-007-node115-p03-tx-map-drop/build.sh $TMPDIR/txout
    python3 -B research/work-items/RE-007-node115-p03-tx-map-drop/tools/packet.py         research/work-items/RE-007-node115-p03-tx-map-drop --rebuild --objects $TMPDIR/txout/objects
    python3 -B research/work-items/RE-007-node115-p03-tx-map-drop/tools/packet.py         research/work-items/RE-007-node115-p03-tx-map-drop --check

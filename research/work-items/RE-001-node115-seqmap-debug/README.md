# RE-001 SeqMap Debug: sorted-map formatting of insertion-ordered maps (node #115)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only; the captured binary is never run. The probe is compiled, never run.

### Result

Five complete functions (684 bytes, 3 distinct bodies) equal a rustc 1.95.0 rebuild outside the 35
relocation fields rustc records (544 compared bytes). verify.py flips each compared byte and shifts
each window by one byte; all 544 flips and 5 shifts are rejected. The relocation destinations are
decoded from #115, not linked, so they are observations of the target.

| #115 window | Bytes | Entry row | from_iter called | Map formatter called |
| --- | --- | --- | --- | --- |
| 0x2a8d450-0x2a8d4d8 | 136 | 24 B, key in the middle | 0x2cfddf0 | 0x2e36b70 |
| 0x2a8d5c0-0x2a8d647 | 135 | 32 B, 16-byte key first | 0x2cfbdd0 | 0x2e35fc0 |
| 0x2a8d650-0x2a8d6db | 139 | 160 B, 20-byte key last | 0x2cfc550 | 0x2e36d80 |
| 0x4e39520-0x4e395a7 | 135 | second copy of 0x2a8d5c0 | 0x4d546c0 | 0x4e044f0 |
| 0x4e39260-0x4e392eb | 139 | second copy of 0x2a8d650 | 0x4d549e0 | 0x4e04910 |

### Observations

- Each function is the blanket Debug for a reference: it loads the map pointer, reads the entry
  vector pointer at +8 and length at +0x10, calls a registered L1Map::from_iter over borrowed pairs
  (RE-001-node115-base-l1map-from-iter), calls a registered map Debug formatter
  (RE-001-node115-residual-map-debug and node115-l1map-debug-*), then frees the temporary map inline:
  the VecDeque buffer at 16 bytes per pair, or the BTreeMap through its out-of-line Drop. The cleanup
  pad calls the registered L1Map drop glue (callee_equal true in records.json for all five).
- No direct caller. Each is reached through a Debug vtable: slots 0x643b640 and 0x643b680 are read by
  the registered CloidTracker and UserCloidTracker formatters (0x2772bc0, 0x27725c0); the second
  copies through 0x649ce68 and 0x649cea8 from 0x4d9afe0 and 0x4d99fa0. 0x2a8d450 is loaded by the
  crossed-book formatters 0x241e4b0 and 0x241f050.
- Built as an rlib linked into a small executable, the two calls into the crate's own generic map
  code stay GOT-indirect (6 bytes each, 2 bytes too long). One executable crate with ThinLTO gives
  direct calls, as in #115. A formatter stand-in that only writes a string is argument-promoted by
  LLVM and changes the call; a real debug_map formatter does not.

### Inference

- The entry rows fit IndexMap buckets: CloidTracker.user_trackers is SeqMap<User, UserCloidTracker>
  (160-byte bucket), UserCloidTracker.cloid_to_oid is SeqMap<Cloid, Oid> (32-byte bucket) and the
  book's oid_to_key is FastSeqMap<Oid, BookOrderKey> (24-byte bucket), as typed in the harness of
  RE-008-alt-pair-contexts. So the node formats its insertion-ordered maps as a key-sorted L1Map.
- Attributed to foundation with the other SeqMap and L1Map windows; the code is first-party.

### Not established

- The real key and value types; probe rows are layout representatives and the field names are ours.
- Whether the node Debug impl is written on SeqMap or on a shared helper that SeqMap calls; both
  give the same body once inlined.

### Reproduce

    python3 research/work-items/RE-001-node115-seqmap-debug/verify.py
    python3 research/work-items/RE-001-node115-seqmap-debug/verify.py --static

Requires rustc 1.95.0 (rustup toolchain 1.95.0) for the rebuild; --static needs only Python.
offline.log holds both runs.

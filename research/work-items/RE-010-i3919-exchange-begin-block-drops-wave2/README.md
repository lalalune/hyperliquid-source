RE-010-i3919-exchange-begin-block-drops-wave2
=============================================

Status: five exchange drop functions are relocation-qualified against node #115. This is a
partial step toward the exchange identity gate (#3919); it does not close it.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Only direct call site |
| --- | ---: | ---: | ---: | --- |
| 0x2ca2d10 | 57 | 49 / 49 | 2 | 0x2beae44 |
| 0x2c87230 | 43 | 35 / 35 | 2 | 0x2beae6b |
| 0x2c8b060 | 56 | 48 / 48 | 2 | 0x2beae51 |
| 0x2c8c860 | 102 | 82 / 82 | 5 | 0x2beaab9 |
| 0x24fee80 | 160 | 152 / 152 | 2 | six sites, see below |

Total 418 bytes, five new windows in research/byte-windows/fp-exchange.json (none of these
extents was registered before). For the first four FDEs the only call/jmp rel32 site lies in
the exchange begin-block body 0x2bdf8f0..0x2beafa1 (the body of the hook matched in
RE-010-i3919-exchange-prune-retain-callees). 0x24fee80 has six direct call sites:
0x2be759e (begin-block), 0x2c8c881 (0x2c8c860 above), 0x2c8cef8 (0x2c8cee0, called only from
begin-block), 0x2dc85fe (0x2dc83f0, called only from begin-block) and 0x23654b1, 0x2365520
(0x23650a0, called only from 0x23afcc0, called only from 0x2dc83f0). Two clean builds agree. Each relocation is bound to
its linked destination: GOT slot 0x64df4a0 holding 0x635de30 (_rjem_sdallocx, window
node115-native-w3-tls-0320), BTreeMap drops 0x2474870 and 0x247a370 (registered foundation
windows node115-rsc-*), BTreeMap drop 0x247a840, VecDeque drop 0x24fee80 and _Unwind_Resume
0x63f0a50 (not registered), and drop_in_place::<(u64, V)> 0x24aaf80 (registered foundation
window node115-rsc-24aaf80). Every 1-bit flip of the linked bytes and every renamed source
symbol is rejected.

Inferences
----------

- 0x2ca2d10 is drop_in_place::<Option<Store>> for the timestamp store pruned by hook 0x2dcf770:
  the capacity niche 0x8000000000000000 selects the BTreeMap, 0x8000000000000001 is None, and
  the VecDeque frees cap * 32 bytes.
- 0x2c87230: enum of VecDeque with 21-byte align-1 entries and BTreeMap<[u8; 20], ()> (leaf
  edges at 0xf8 and len at 0xe6 in 0x247a370 fit 20-byte keys and zero-sized values).
- 0x2c8b060: struct of two Vec with 16-byte elements.
- 0x2c8c860: enum of VecDeque with 112-byte entries and BTreeMap<u64, V> with a 104-byte V
  (0x247a840 drops values at node + 0x60 + idx * 0x68).
- 0x24fee80 is <VecDeque<(u64, V)> as Drop>::drop for that 112-byte entry: it drops both ring
  slices through 0x24aaf80. V's field offsets come from its drop 0x243a410: three Vec with
  16-byte elements at +0, +0x18, +0x30, a plain 8-byte field at +0x48 and Vec<String> at +0x50.
  The probe nests the first four fields in one struct because rustc moves a flat u64 to the end;
  with this layout the probe's drop_in_place::<(u64, V)> and drop_in_place::<V> also equal the
  already registered 0x24aaf80 and 0x243a410 outside relocations (measured with the scratch
  harness, not claimed here).

Unknowns
--------

The element and value types in probe/exch/src/lib.rs are stand-ins with the same size,
alignment and drop shape; their real field types are not known. The probe keeps a few extra
BTreeMap drop users (drop_map_*, drop_map104_*); whether they are needed to keep the map drop
out of line was not tested. Not matched: the map drop 0x247a840 and the iterator drop 0x2c8cee0
(enum of btree_map::IntoIter<u64, V> and the VecDeque). The probe keeps
Handle::drop_key_val out of line there (167 vs 176 B, 197 vs 206 B), while the target inlines
it and calls V's drop 0x243a410 directly.

Reproduction
------------

    python3 research/work-items/RE-010-i3919-exchange-begin-block-drops-wave2/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py

The probe uses the allocator stand-in base crate from the prune packet (jemalloc symbols,
linked with --unresolved-symbols=ignore-all) and chrono 0.4.38 from src/node115-base/vendor.

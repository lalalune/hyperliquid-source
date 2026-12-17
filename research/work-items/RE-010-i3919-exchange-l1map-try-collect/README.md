RE-010-i3919-exchange-l1map-try-collect
=======================================

Status: partial; it does not close the exchange identity gate (#3919). Two core::iter::adapters::try_process
instantiations, 0x50fa520 and 0x50fa820 (766 bytes each), are relocation-qualified against node #115
and registered with a rust-core dependency tag. They add no first-party credit. The same probe also
rebuilds the String-keyed L1Map row builder 0x4dbf670 as an unclaimed control. Its window belongs to
RE-010-i3919-exchange-l1map-from-string-rows.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call site | Window |
| --- | ---: | ---: | ---: | --- | --- |
| 0x50fa520 | 766 | 722 / 722 | 11 | 0x5391b78 (in FDE 0x538cd30, 44573 B) | new, dep-rust-core-02.json, dependency rust-core |
| 0x50fa820 | 766 | 722 / 722 | 11 | 0x539c998 (in FDE 0x5397b50, 44573 B) | new, dep-rust-core-02.json, dependency rust-core |
| 0x4dbf670 | 271 | 235 / 235 | 9 | 0x50fa599, 0x50fa899 | control, already registered |

Both extents were unregistered before this packet; tools/byte_window_overlaps.py printed nothing after
registration (offline.log). Two clean builds agree. The relocations are bound to their linked
destinations. Each try_process calls its own Vec collector (0x5ba6e50 for 0x50fa520, 0x5b7f730 for
0x50fa820), then the row builder 0x4dbf670, _rjem_sdallocx through the GOT (4 slots),
btree IntoIter::dying_next 0x51e4170 (twice), the drop of the error residual 0x50f0280,
_Unwind_Resume, and panic_in_cleanup through the GOT (0x1680cab). verify.py tells the two probe
copies apart by the iterator next() symbol their collector calls (it_next or it_next2). Every 1-bit
flip of the linked bytes and every renamed source symbol is rejected.

Inferences
----------

- These are `iter.collect::<Result<L1Map<String, _>, E>>()` for two different iterator types with the
  same 0x48-byte layout. L1Map::from_iter is inlined. L1Map::from_rows is called out of line. On an
  error residual, the collected map is dropped inline (VecDeque rows, or the BTreeMap through
  dying_next).
- E is the exchange error enum seen in other exchange code (0x70 bytes, u16 tag, Ok niche 0x1a2 =
  418 variants, drop out of line). The probe uses a 418-variant layout stand-in, not the real enum.
- The iterator types are layout stand-ins (String first, so the GenericShunt keeps the iterator ahead
  of the residual pointer; with [u64; 9] the fields swap). Their next() is opaque.
- Probe structure: from_rows is a non-inline generic, so the exchange crate instantiates it locally.
  After ThinLTO it is internal, which drops the sret return, as in the target. Only the row sort is
  instantiated in the base crate (upstream_rows), which is why driftsort_main is reached through the
  GOT. This also reproduces 0x4dbf670 without the private wrapper used in the from-string-rows packet.

Unknowns
--------

- Component ownership of the callers is unresolved. 0x538cd30 and 0x5397b50 are unregistered
  44573-byte functions. They call windows of foundation, action-wire, consensus, action-dispatch,
  dex-registry, exchange, assets, orderbook and risk. The windows here keep component exchange, in
  line with the L1Map row-builder packets, but their dependency tag means they add no first-party
  exchange credit.
- The real iterator and value types are not known. The Vec collectors 0x5ba6e50 and 0x5b7f730 and the
  error drop 0x50f0280 are not matched.

Reproduction
------------

    python3 research/work-items/RE-010-i3919-exchange-l1map-try-collect/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py -k try_collect

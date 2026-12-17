RE-010-i3919-exchange-begin-block-drops-wave4
=============================================

Status: two exchange drop functions are relocation-qualified against node #115. This is a
partial step toward the exchange identity gate (#3919); it does not close it.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites |
| --- | ---: | ---: | ---: | --- |
| 0x2ca0220 | 204 | 168 / 168 | 9 | 0x2bea5c6 (begin-block) |
| 0x2c9ff60 | 117 | 101 / 101 | 4 | 0x2ca02d9 (in 0x2ca0220) |

Total 321 bytes, two new windows in research/byte-windows/fp-exchange.json; neither extent
overlapped a registered window. Two clean builds agree. Relocations are bound to their linked
destinations: BTreeMap drops 0x2478c60 and 0x2474870 (registered foundation windows
node115-rsc-2478c60 and node115-rsc-2474870), 0x2c9ff60, _Unwind_Resume 0x63f0a50, and GOT slots
whose RELATIVE values are _rjem_sdallocx 0x635de30 and core::panicking::panic_in_cleanup 0x1680cab.
Every 1-bit flip of the linked bytes and every renamed source symbol is rejected.

Inferences
----------

- 0x2ca0220 drops a 112-byte begin-block state struct. First it drops a Store-like enum at +0x50:
  a VecDeque of 88-byte entries, or with the capacity niche a BTreeMap whose leaf offsets in 0x2478c60
  (scratch disassembly, not archived) fit 88 bytes of key and value per slot. Then it drops the
  trailing fields: two Vec with 16-byte elements at +0 and +0x18, and at +0x30 the
  Option<Store> of RE-010-i3919-exchange-begin-block-drops-wave2 (same map drop 0x2474870,
  same niches).
- The unwind path calls 0x2c9ff60, which drops exactly those trailing fields. That fits a nested
  struct (Store88 declared first, then a struct of the trailing fields), which the probe uses.

Unknowns
--------

The key and value types of the 88-byte entries (the probe uses u64 and [u64; 10]), the element
type of the two Vec, and the names of the struct and its fields are unknown. The probe keeps a
few extra BTreeMap drop users (dm*, dk*); whether they are needed was not tested.

Reproduction
------------

    python3 research/work-items/RE-010-i3919-exchange-begin-block-drops-wave4/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py

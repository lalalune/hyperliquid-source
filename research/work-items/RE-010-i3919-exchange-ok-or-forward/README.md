RE-010-i3919-exchange-ok-or-forward
===================================

Status: partial step toward the exchange identity gate (#3919); it does not close it. One exchange
function, the guard-and-forward body at 0x2c6bad0, is relocation-qualified against node #115.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites | Window |
| --- | ---: | ---: | ---: | --- | --- |
| 0x2c6bad0 | 285 | 277 / 277 | 2 | 0x2c77af7 (in exchange window 0x2c77640) | new, fp-exchange.json, first-party |

The extent was unregistered before this packet; tools/byte_window_overlaps.py printed nothing after
registration (offline.log). First-party credit: 285 bytes.

Two clean builds agree. The two relocations are bound to their linked destinations: the PLT32 call at
+0x3b to drop_in_place of the error enum 0x2c94f00, and the GOTPCREL call at +0xa7 through slot
0x64e7e70, whose RELATIVE value is 0x3c34fd0. Every 1-bit flip of the linked bytes and every renamed
source symbol is rejected. Neither callee is matched or registered here.

Inferences
----------

- The error value (u16 tag 0x10a in a 0x70-byte enum whose Ok niche is 0x1a2) is stored to its stack
  slot before the Option test and dropped out of line on the Some path. An eager ok_or(E::X)? on an
  Option at +0x80 (tag 1 = Some, payload unused) reproduces this; an explicit if/return form sinks
  the store into the Some path and does not.
- The request is 0x50 bytes: offset 0 is a 16-byte value stored as two quadwords (2, then 0), which a
  struct of a u64-repr enum (value 2) and a u64 (0) reproduces, including field placement; +0x10 is a
  NonZero u64 argument; +0x18 is a 12-byte, 4-aligned value copied from +0x60 of the state ([u32; 3]
  stand-in; separate u64 and u32 fields give a different load order); +0x24 and +0x38 are the two
  20-byte address arguments; +0x4c is the byte at +0xb9a of the state.
- Attribution to exchange: the only direct call site is inside the registered exchange window
  node115-exchange-validator-action-2c77640; verify.py checks this.

Unknowns
--------

The real names and types of the Option, the 12-byte value, the request and the error enum (only
layout, tags and drop behaviour are fixed); what 0x3c34fd0 does.

Reproduction
------------

    python3 research/work-items/RE-010-i3919-exchange-ok-or-forward/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py -k ok_or_forward

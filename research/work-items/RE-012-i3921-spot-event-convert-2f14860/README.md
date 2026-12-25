RE-012 / 3921: spot event conversion 0x2f14860 (component assets, unmatched same-extent candidate)
==================================================================================================

- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: PARTIAL. The complete FDE 0x2f14860..0x2f14cc8 (1128 B) is compared with a rebuilt function of the same
  length and the same instruction count (237): 1014 raw-equal bytes, 64 relocation bytes, 50 other differing bytes.
  The relocations bind to _rjem_malloc, memcpy, raw_vec::handle_error, _rjem_sdallocx and _Unwind_Resume, and the
  three 16-byte literals (prefixes of "Liquidated Cross" / "Liquidated Isolated") compare equal. Registered as an
  unmatched same-extent candidate, component assets. Not a match; no gate change.
- Every number comes from verify.py; offline.log is the recorded run (rebuild in an empty directory, 9 negative
  controls).

Observed
--------

- Reached only through GOT slot 0x64e8bd8 (no direct callers; verify.py checks that). The GOT users are the assets
  per-user spot event writer 0x51fbf70 and l1 helpers, so the owner is component assets as for the sibling
  constructor 0x2f145c0 (RE-012-i3921-spot-event-record-2f145c0).
- fn(&Event) -> Record (0x118 B): clones the coin and kind Strings, clones the token Option<String> or writes "USDC",
  copies the numeric fields and derives a liquidation group: Some(user) and method when the event carries one;
  otherwise the Event+0 Option<f64>; otherwise, when kind starts with "Liquidated Cross" or "Liquidated Isolated",
  the price with method Backstop; otherwise None.

Inferred (model, harness/src/spot_meta.rs)
------------------------------------------

- The model is the spot_meta.rs of the 0x2f145c0 packet with revised Event fields (f64 z0/y0/y2/y3, Option<[u8; 20]>
  oa, liq as a tuple Option<([u8; 20], Method)> so the method sits at +0x11c) plus Record and record_from. The
  constructor 0x2f145c0 still compiles to the same bytes with these revisions. Field names are stand-ins.

Not solved
----------

- The 50 differing bytes are register choices (target keeps z0 in xmm2 and the liquidation price in xmm3; the
  rebuild swaps them) and the order of the final 20-byte payload stores (target dword at +0x81 then 16 bytes at
  +0x71). Earlier probes (notes of worker info-api-p01) tried declaration and literal orders, a newtype address,
  token expression forms, by-reference bindings and inlining the liquidation helper without effect.

Reproduction
------------

```sh
python3 -B research/work-items/RE-012-i3921-spot-event-convert-2f14860/verify.py --rebuild --self-test
python3 -B -m unittest tests/test_i3921_spot_event_convert_2f14860_115.py
```

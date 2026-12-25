RE-012 / 3921: spot event conversion 0x2f14860 (component assets, matched)
==========================================================================

- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: the complete FDE 0x2f14860..0x2f14cc8 (1128 B, 237 instructions) equals the rebuilt function outside its
  relocation fields: 1064 raw-equal bytes, 64 relocation bytes, 0 other differing bytes. The relocations bind to
  _rjem_malloc, memcpy, raw_vec::handle_error, _rjem_sdallocx and _Unwind_Resume, and the three 16-byte literals
  (prefixes of "Liquidated Cross" / "Liquidated Isolated") compare equal. Relocation fields are not linked or credited
  as raw-equal by this packet.
- Before 2026-12-25 this window was an unmatched same-extent candidate (50 differing bytes).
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

- The 32 bytes at Event+0x90 (Record+0xb0) are copied load, load, store, store, as one 32-byte value.

Inferred (model, harness/src/spot_meta.rs)
------------------------------------------

- The model is the spot_meta.rs of the 0x2f145c0 packet with revised Event fields (f64 z0/y0/y2/y3, Option<[u8; 20]>
  oa, liq as a tuple Option<([u8; 20], Method)> so the method sits at +0x11c) plus Record and record_from.
- What closed the difference: the 32 bytes are one field (a [u8; 32] newtype, called Hash here), not four u64, and the
  Record literal lists the fields in declaration order. A transaction hash fits the position in the record; the name is
  an inference.
- The constructor 0x2f145c0 (window in RE-012-i3921-spot-event-record-2f145c0) is compared in the same rebuild and still
  has 0 bytes differing outside relocations. This needs Default of the newtype to return a constant; a derived Default
  gives 661 instead of 662 B. All other field names are stand-ins.
- harness/jemalloc.rs is the allocator interface of tikv-jemallocator without the C library. The object files are
  compared before linking, so any host with rustc 1.95.0 and the target x86_64-unknown-linux-gnu can rebuild.

Reproduction
------------

```sh
python3 -B research/work-items/RE-012-i3921-spot-event-convert-2f14860/verify.py --rebuild --self-test
python3 -B tools/run_tests.py --only tests/test_i3921_spot_event_convert_2f14860_115.py
```
